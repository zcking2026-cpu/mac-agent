package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"sync"
)

const defaultProtocolVersion = "2024-11-05"

var supportedProtocolVersions = map[string]bool{
	"2025-03-26": true,
	"2024-11-05": true,
}

// ToolDef describes an MCP tool registered on the server.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ContentBlock represents an MCP text or image content item inside CallToolResult.
type ContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// CallToolResult represents the MCP tools/call response payload.
type CallToolResult struct {
	Content []ContentBlock `json:"content"`
	IsError bool           `json:"isError,omitempty"`
}

// ToolHandler executes a registered MCP tool with its raw JSON arguments object.
type ToolHandler func(ctx context.Context, args json.RawMessage) (CallToolResult, error)

type registeredTool struct {
	def     ToolDef
	handler ToolHandler
}

// Server implements a newline-delimited Stdio JSON-RPC 2.0 MCP server.
type Server struct {
	name    string
	version string
	logOut  io.Writer

	mu       sync.RWMutex
	toolList []ToolDef
	tools    map[string]registeredTool

	writeMu sync.Mutex
	logMu   sync.Mutex

	inFlightMu sync.Mutex
	inFlight   map[string]context.CancelFunc
}

// NewServer creates a new MCP Server writing diagnostic logs strictly to logOut (never stdout).
func NewServer(name, version string, logOut io.Writer) *Server {
	if logOut == nil {
		logOut = io.Discard
	}
	return &Server{
		name:     name,
		version:  version,
		logOut:   logOut,
		tools:    make(map[string]registeredTool),
		inFlight: make(map[string]context.CancelFunc),
	}
}

// RegisterTool registers or replaces a tool definition and handler on the server.
func (s *Server) RegisterTool(def ToolDef, handler ToolHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tools[def.Name]; !exists {
		s.toolList = append(s.toolList, def)
	} else {
		for i := range s.toolList {
			if s.toolList[i].Name == def.Name {
				s.toolList[i] = def
				break
			}
		}
	}
	s.tools[def.Name] = registeredTool{def: def, handler: handler}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type readItem struct {
	line []byte
	err  error
}

// Serve processes newline-delimited JSON-RPC 2.0 messages from in and writes responses to out.
// Notifications (messages without an id) never emit any bytes to out.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	if in == nil || out == nil {
		return errors.New("mcp server requires non-nil in and out streams")
	}

	lineCh := make(chan readItem)
	stopRead := make(chan struct{})
	defer close(stopRead)

	go func() {
		defer close(lineCh)
		// Use bufio.Reader.ReadBytes instead of bufio.Scanner so payloads > 64 KB work without truncation.
		reader := bufio.NewReaderSize(in, 64*1024)
		for {
			line, err := reader.ReadBytes('\n')
			select {
			case lineCh <- readItem{line: line, err: err}:
			case <-stopRead:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-lineCh:
			if !ok {
				return nil
			}
			trimmed := bytes.TrimSpace(item.line)
			if len(trimmed) > 0 {
				s.handleLine(ctx, out, &wg, trimmed)
			}
			if item.err != nil {
				if errors.Is(item.err, io.EOF) {
					return nil
				}
				return item.err
			}
		}
	}
}

func (s *Server) handleLine(ctx context.Context, out io.Writer, wg *sync.WaitGroup, line []byte) {
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		s.logf("json-rpc parse error: %v", err)
		s.writeError(out, json.RawMessage("null"), -32700, "parse error: "+err.Error())
		return
	}

	id := bytes.TrimSpace(req.ID)
	isNotification := len(id) == 0 || (bytes.Equal(id, []byte("null")) && strings.HasPrefix(req.Method, "notifications/"))
	if isNotification {
		s.handleNotification(req)
		return
	}

	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		s.writeError(out, id, -32600, "unsupported jsonrpc version")
		return
	}

	switch req.Method {
	case "initialize":
		s.handleInitialize(out, id, req.Params)
	case "ping":
		s.writeResult(out, id, map[string]any{})
	case "tools/list":
		s.handleToolsList(out, id)
	case "tools/call":
		s.handleToolsCall(ctx, out, wg, id, req.Params)
	default:
		s.writeError(out, id, -32601, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func (s *Server) handleNotification(req rpcRequest) {
	switch req.Method {
	case "notifications/initialized":
		s.logf("client initialized")
	case "notifications/cancelled":
		var params struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &params) == nil {
			key := string(bytes.TrimSpace(params.RequestID))
			if key != "" {
				s.inFlightMu.Lock()
				cancel := s.inFlight[key]
				s.inFlightMu.Unlock()
				if cancel != nil {
					cancel()
				}
			}
		}
	default:
		s.logf("ignored notification %q", req.Method)
	}
}

func (s *Server) handleInitialize(out io.Writer, id json.RawMessage, rawParams json.RawMessage) {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(rawParams) > 0 {
		_ = json.Unmarshal(rawParams, &params)
	}

	negotiated := defaultProtocolVersion
	if supportedProtocolVersions[params.ProtocolVersion] {
		negotiated = params.ProtocolVersion
	}

	s.writeResult(out, id, map[string]any{
		"protocolVersion": negotiated,
		"capabilities": map[string]any{
			"tools": map[string]any{
				"listChanged": false,
			},
		},
		"serverInfo": map[string]any{
			"name":    s.name,
			"version": s.version,
		},
	})
}

func (s *Server) handleToolsList(out io.Writer, id json.RawMessage) {
	s.mu.RLock()
	tools := make([]ToolDef, len(s.toolList))
	copy(tools, s.toolList)
	s.mu.RUnlock()

	s.writeResult(out, id, map[string]any{
		"tools": tools,
	})
}

func (s *Server) handleToolsCall(ctx context.Context, out io.Writer, wg *sync.WaitGroup, id json.RawMessage, rawParams json.RawMessage) {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(rawParams) == 0 || json.Unmarshal(rawParams, &params) != nil || strings.TrimSpace(params.Name) == "" {
		s.writeError(out, id, -32602, "invalid tools/call params")
		return
	}

	s.mu.RLock()
	tool, exists := s.tools[params.Name]
	s.mu.RUnlock()
	if !exists {
		s.writeError(out, id, -32602, fmt.Sprintf("unknown tool: %s", params.Name))
		return
	}

	args := bytes.TrimSpace(params.Arguments)
	if len(args) == 0 || bytes.Equal(args, []byte("null")) {
		args = json.RawMessage("{}")
	}

	idCopy := append(json.RawMessage(nil), id...)
	idKey := string(idCopy)
	callCtx, cancel := context.WithCancel(ctx)

	s.inFlightMu.Lock()
	s.inFlight[idKey] = cancel
	s.inFlightMu.Unlock()

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			cancel()
			s.inFlightMu.Lock()
			delete(s.inFlight, idKey)
			s.inFlightMu.Unlock()
		}()
		defer func() {
			if r := recover(); r != nil {
				s.logf("panic in tool %s: %v\n%s", params.Name, r, string(debug.Stack()))
				s.writeResult(out, idCopy, toolErrorResult(fmt.Sprintf("internal error in %s: %v", params.Name, r)))
			}
		}()

		res, err := tool.handler(callCtx, args)
		if err != nil {
			s.writeResult(out, idCopy, clientErrorResult(err))
			return
		}
		if len(res.Content) == 0 {
			res.Content = []ContentBlock{{Type: "text", Text: "{}"}}
		}
		s.writeResult(out, idCopy, res)
	}()
}

func (s *Server) writeResult(out io.Writer, id json.RawMessage, result any) {
	s.writeEnvelope(out, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func (s *Server) writeError(out io.Writer, id json.RawMessage, code int, message string) {
	s.writeEnvelope(out, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcError{
			Code:    code,
			Message: message,
		},
	})
}

func (s *Server) writeEnvelope(out io.Writer, resp rpcResponse) {
	payload, err := json.Marshal(resp)
	if err != nil {
		s.logf("failed to marshal JSON-RPC response: %v", err)
		return
	}
	payload = append(payload, '\n')

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if _, err := out.Write(payload); err != nil {
		s.logf("failed to write JSON-RPC response: %v", err)
	}
}

func (s *Server) logf(format string, args ...any) {
	if s.logOut == nil {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	_, _ = fmt.Fprintf(s.logOut, "[mac-agent-mcp] "+format+"\n", args...)
}
