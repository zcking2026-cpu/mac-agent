package simulator

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os/exec"
	"strconv"
	"strings"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

const defaultDescribeUIMaxBytes = 65536

// ErrMissingDependency is returned (wrapped inside MissingDependencyError) when
// an optional Mac CLI dependency such as axe or pymobiledevice3 is not installed.
var ErrMissingDependency = errors.New("simulator: missing dependency")

// MissingDependencyError describes a missing external CLI dependency and how to install it.
type MissingDependencyError struct {
	Dependency  string
	Message     string
	InstallHint protocol.EnvInstallRequest
}

// Error implements the error interface.
func (e *MissingDependencyError) Error() string {
	if e == nil {
		return ErrMissingDependency.Error()
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("simulator: missing dependency %q", e.Dependency)
}

// Unwrap allows errors.Is(err, ErrMissingDependency) to match.
func (e *MissingDependencyError) Unwrap() error {
	return ErrMissingDependency
}

// SimUIDriver drives interactive iOS Simulator UI automation via AXe.
type SimUIDriver interface {
	Execute(ctx context.Context, udid string, req protocol.SimUIRequest) (protocol.SimUIResponse, error)
}

// ExecSimUIDriver implements SimUIDriver by invoking the `axe` CLI.
type ExecSimUIDriver struct {
	runner    StdinCommandRunner
	lookupBin func(string) string
}

var _ SimUIDriver = (*ExecSimUIDriver)(nil)

// NewExecSimUIDriver creates an ExecSimUIDriver backed by runner and lookupBin.
// If runner is nil, NewOSCommandRunner(nil) is used. If lookupBin is nil, exec.LookPath is used.
func NewExecSimUIDriver(runner StdinCommandRunner, lookupBin func(string) string) *ExecSimUIDriver {
	if runner == nil {
		runner = NewOSCommandRunner(nil)
	}
	if lookupBin == nil {
		lookupBin = defaultLookupBin
	}
	return &ExecSimUIDriver{
		runner:    runner,
		lookupBin: lookupBin,
	}
}

func defaultLookupBin(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

func missingAxeError() error {
	return &MissingDependencyError{
		Dependency: "axe",
		Message:    "AXe CLI ('axe') is not installed",
		InstallHint: protocol.EnvInstallRequest{
			Manager:  "brew",
			Packages: []string{"cameroncooke/axe/axe"},
		},
	}
}

var swipeDirectionToGesturePreset = map[string]string{
	"up":           "scroll-up",
	"down":         "scroll-down",
	"left":         "scroll-left",
	"right":        "scroll-right",
	"scroll-up":    "scroll-up",
	"scroll-down":  "scroll-down",
	"scroll-left":  "scroll-left",
	"scroll-right": "scroll-right",
}

var allowedAxeButtons = map[string]struct{}{
	"home":        {},
	"lock":        {},
	"side-button": {},
	"siri":        {},
	"apple-pay":   {},
}

func validateCLIArg(val, field string) error {
	if strings.ContainsRune(val, 0) {
		return fmt.Errorf("simulator: %s contains NUL byte", field)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("simulator: %s must not start with '-'", field)
	}
	return nil
}

func validateFiniteFloat(v float64, field string) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Errorf("simulator: %s must be finite", field)
	}
	return nil
}

func formatFloatArg(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

type axeInvocation struct {
	args      []string
	stdinText string
	useStdin  bool
	maxBytes  int
}

func buildAxeInvocation(udid string, req protocol.SimUIRequest) (axeInvocation, error) {
	if err := ValidateUDID(udid); err != nil {
		return axeInvocation{}, err
	}

	switch req.Action {
	case "describe_ui":
		if req.MaxBytes < 0 {
			return axeInvocation{}, errors.New("simulator: max_bytes must not be negative")
		}
		maxBytes := req.MaxBytes
		if maxBytes == 0 {
			maxBytes = defaultDescribeUIMaxBytes
		}
		if (req.X == nil) != (req.Y == nil) {
			return axeInvocation{}, errors.New("simulator: describe_ui requires both x and y when specifying point")
		}
		args := []string{"describe-ui", "--udid", udid}
		if req.X != nil && req.Y != nil {
			if err := validateFiniteFloat(*req.X, "x"); err != nil {
				return axeInvocation{}, err
			}
			if err := validateFiniteFloat(*req.Y, "y"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "--point", formatFloatArg(*req.X)+","+formatFloatArg(*req.Y))
		}
		return axeInvocation{args: args, maxBytes: maxBytes}, nil

	case "tap":
		hasID := req.ID != ""
		hasLabel := req.Label != ""
		hasValue := req.Value != ""
		hasX := req.X != nil
		hasY := req.Y != nil
		if hasX != hasY {
			return axeInvocation{}, errors.New("simulator: tap requires both x and y for coordinate targeting")
		}
		hasCoords := hasX && hasY
		modeCount := 0
		for _, active := range []bool{hasID, hasLabel, hasValue, hasCoords} {
			if active {
				modeCount++
			}
		}
		if modeCount != 1 {
			return axeInvocation{}, errors.New("simulator: tap requires exactly one target selector (id, label, value, or x+y)")
		}
		if req.Count < 0 {
			return axeInvocation{}, errors.New("simulator: tap count must not be negative")
		}
		if err := validateFiniteFloat(req.Hold, "hold"); err != nil {
			return axeInvocation{}, err
		}
		if req.Hold < 0 {
			return axeInvocation{}, errors.New("simulator: tap hold must not be negative")
		}

		args := []string{"tap", "--udid", udid}
		switch {
		case hasID:
			if err := validateCLIArg(req.ID, "id"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "--id", req.ID)
		case hasLabel:
			if err := validateCLIArg(req.Label, "label"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "--label", req.Label)
		case hasValue:
			if err := validateCLIArg(req.Value, "value"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "--value", req.Value)
		case hasCoords:
			if err := validateFiniteFloat(*req.X, "x"); err != nil {
				return axeInvocation{}, err
			}
			if err := validateFiniteFloat(*req.Y, "y"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "-x", formatFloatArg(*req.X), "-y", formatFloatArg(*req.Y))
		}
		if req.Count > 0 {
			args = append(args, "--count", strconv.Itoa(req.Count))
		}
		if req.Hold > 0 {
			args = append(args, "--hold", formatFloatArg(req.Hold))
		}
		return axeInvocation{args: args}, nil

	case "swipe":
		preset, ok := swipeDirectionToGesturePreset[req.Direction]
		if !ok {
			return axeInvocation{}, fmt.Errorf("simulator: invalid swipe direction %q", req.Direction)
		}
		args := []string{"gesture", preset, "--udid", udid}
		if req.InsideID != "" {
			if err := validateCLIArg(req.InsideID, "inside_id"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "--inside-id", req.InsideID)
		}
		if req.InsideLabel != "" {
			if err := validateCLIArg(req.InsideLabel, "inside_label"); err != nil {
				return axeInvocation{}, err
			}
			args = append(args, "--inside-label", req.InsideLabel)
		}
		return axeInvocation{args: args}, nil

	case "type":
		if req.Text == "" {
			return axeInvocation{}, errors.New("simulator: type text must not be empty")
		}
		args := []string{"type", "--stdin", "--udid", udid}
		return axeInvocation{
			args:      args,
			stdinText: req.Text,
			useStdin:  true,
		}, nil

	case "button":
		if _, ok := allowedAxeButtons[req.Button]; !ok {
			return axeInvocation{}, fmt.Errorf("simulator: invalid button %q", req.Button)
		}
		if err := validateFiniteFloat(req.Duration, "duration"); err != nil {
			return axeInvocation{}, err
		}
		if req.Duration < 0 {
			return axeInvocation{}, errors.New("simulator: button duration must not be negative")
		}
		args := []string{"button", req.Button, "--udid", udid}
		if req.Duration > 0 {
			args = append(args, "--duration", formatFloatArg(req.Duration))
		}
		return axeInvocation{args: args}, nil

	default:
		return axeInvocation{}, fmt.Errorf("simulator: unsupported ui action %q", req.Action)
	}
}

// Execute validates req and runs the corresponding AXe CLI command against the target simulator.
func (d *ExecSimUIDriver) Execute(ctx context.Context, udid string, req protocol.SimUIRequest) (protocol.SimUIResponse, error) {
	inv, err := buildAxeInvocation(udid, req)
	if err != nil {
		return protocol.SimUIResponse{}, err
	}

	axeBin := d.lookupBin("axe")
	if axeBin == "" {
		return protocol.SimUIResponse{}, missingAxeError()
	}

	var stdout, stderr []byte
	if inv.useStdin {
		stdout, stderr, err = d.runner.RunWithStdin(ctx, strings.NewReader(inv.stdinText), nil, axeBin, inv.args...)
	} else {
		stdout, stderr, err = d.runner.Run(ctx, axeBin, inv.args...)
	}
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return protocol.SimUIResponse{}, missingAxeError()
		}
		return protocol.SimUIResponse{}, formatCmdError("axe "+inv.args[0], err, stderr)
	}

	if req.Action == "describe_ui" {
		raw := string(stdout)
		out := truncateUTF8(raw, inv.maxBytes)
		return protocol.SimUIResponse{
			UDID:      udid,
			Action:    req.Action,
			Output:    out,
			Truncated: len(out) < len(raw),
		}, nil
	}

	return protocol.SimUIResponse{
		UDID:   udid,
		Action: req.Action,
		Output: strings.TrimSpace(string(stdout)),
	}, nil
}
