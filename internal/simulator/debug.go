package simulator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/mac-agent/mac-agent/internal/protocol"
)

// SimDebugDriver runs native xcrun simctl debugging actions against a simulator.
type SimDebugDriver interface {
	Execute(ctx context.Context, udid string, req protocol.SimDebugRequest) (protocol.SimDebugResponse, error)
}

// ExecSimDebugDriver implements SimDebugDriver by invoking `xcrun simctl`.
type ExecSimDebugDriver struct {
	runner StdinCommandRunner
}

var _ SimDebugDriver = (*ExecSimDebugDriver)(nil)

// NewExecSimDebugDriver creates an ExecSimDebugDriver backed by runner.
// If runner is nil, NewOSCommandRunner(nil) is used.
func NewExecSimDebugDriver(runner StdinCommandRunner) *ExecSimDebugDriver {
	if runner == nil {
		runner = NewOSCommandRunner(nil)
	}
	return &ExecSimDebugDriver{runner: runner}
}

var allowedPrivacyActions = map[string]struct{}{
	"grant":  {},
	"revoke": {},
	"reset":  {},
}

var allowedPrivacyServices = map[string]struct{}{
	"all":              {},
	"calendar":         {},
	"contacts-limited": {},
	"contacts":         {},
	"location":         {},
	"location-always":  {},
	"photos-add":       {},
	"photos":           {},
	"media-library":    {},
	"microphone":       {},
	"motion":           {},
	"reminders":        {},
	"siri":             {},
	"camera":           {},
}

var allowedAppearances = map[string]struct{}{
	"light": {},
	"dark":  {},
}

var allowedLocationActions = map[string]struct{}{
	"set":   {},
	"clear": {},
}

func validateOpenURL(rawURL string) error {
	if rawURL == "" {
		return errors.New("simulator: url must not be empty")
	}
	if err := validateCLIArg(rawURL, "url"); err != nil {
		return err
	}
	for _, r := range rawURL {
		if unicode.IsSpace(r) || r < ' ' {
			return fmt.Errorf("simulator: invalid url %q", rawURL)
		}
	}
	return nil
}

// Execute validates req and runs the corresponding `xcrun simctl` debug action.
func (d *ExecSimDebugDriver) Execute(ctx context.Context, udid string, req protocol.SimDebugRequest) (protocol.SimDebugResponse, error) {
	if err := ValidateUDID(udid); err != nil {
		return protocol.SimDebugResponse{}, err
	}

	var (
		stdout []byte
		stderr []byte
		err    error
		opName string
	)

	switch req.Action {
	case "openurl":
		if err := validateOpenURL(req.URL); err != nil {
			return protocol.SimDebugResponse{}, err
		}
		opName = "simctl openurl"
		stdout, stderr, err = d.runner.Run(ctx, "xcrun", "simctl", "openurl", udid, req.URL)

	case "push":
		if err := validateBundleID(req.BundleID); err != nil {
			return protocol.SimDebugResponse{}, err
		}
		if len(req.Payload) == 0 {
			return protocol.SimDebugResponse{}, errors.New("simulator: push payload must not be empty")
		}
		payloadBytes, marshalErr := json.Marshal(req.Payload)
		if marshalErr != nil {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: marshal push payload: %w", marshalErr)
		}

		tmpFile, tmpErr := os.CreateTemp("", "mac-agent-sim-push-*.json")
		if tmpErr != nil {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: create push temp file: %w", tmpErr)
		}
		tmpPath := tmpFile.Name()
		defer func() { _ = os.Remove(tmpPath) }()

		if _, writeErr := tmpFile.Write(payloadBytes); writeErr != nil {
			_ = tmpFile.Close()
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: write push temp file: %w", writeErr)
		}
		if closeErr := tmpFile.Close(); closeErr != nil {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: close push temp file: %w", closeErr)
		}

		opName = "simctl push"
		stdout, stderr, err = d.runner.Run(ctx, "xcrun", "simctl", "push", udid, req.BundleID, tmpPath)

	case "privacy":
		if _, ok := allowedPrivacyActions[req.PrivacyAction]; !ok {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: invalid privacy_action %q", req.PrivacyAction)
		}
		if _, ok := allowedPrivacyServices[req.Service]; !ok {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: invalid privacy service %q", req.Service)
		}
		args := []string{"simctl", "privacy", udid, req.PrivacyAction, req.Service}
		if req.BundleID != "" {
			if err := validateBundleID(req.BundleID); err != nil {
				return protocol.SimDebugResponse{}, err
			}
			args = append(args, req.BundleID)
		}
		opName = "simctl privacy"
		stdout, stderr, err = d.runner.Run(ctx, "xcrun", args...)

	case "appearance":
		if _, ok := allowedAppearances[req.Appearance]; !ok {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: invalid appearance %q", req.Appearance)
		}
		opName = "simctl ui appearance"
		stdout, stderr, err = d.runner.Run(ctx, "xcrun", "simctl", "ui", udid, "appearance", req.Appearance)

	case "pbcopy":
		if req.Text == "" {
			return protocol.SimDebugResponse{}, errors.New("simulator: pbcopy text must not be empty")
		}
		opName = "simctl pbcopy"
		stdout, stderr, err = d.runner.RunWithStdin(ctx, strings.NewReader(req.Text), nil, "xcrun", "simctl", "pbcopy", udid)

	case "location":
		if _, ok := allowedLocationActions[req.LocationAction]; !ok {
			return protocol.SimDebugResponse{}, fmt.Errorf("simulator: invalid location_action %q", req.LocationAction)
		}
		opName = "simctl location"
		if req.LocationAction == "clear" {
			stdout, stderr, err = d.runner.Run(ctx, "xcrun", "simctl", "location", udid, "clear")
		} else {
			if req.Latitude == nil || req.Longitude == nil {
				return protocol.SimDebugResponse{}, errors.New("simulator: location set requires both latitude and longitude")
			}
			lat, lon := *req.Latitude, *req.Longitude
			if err := validateFiniteFloat(lat, "latitude"); err != nil {
				return protocol.SimDebugResponse{}, err
			}
			if err := validateFiniteFloat(lon, "longitude"); err != nil {
				return protocol.SimDebugResponse{}, err
			}
			if lat < -90 || lat > 90 {
				return protocol.SimDebugResponse{}, fmt.Errorf("simulator: latitude %v out of range [-90, 90]", lat)
			}
			if lon < -180 || lon > 180 {
				return protocol.SimDebugResponse{}, fmt.Errorf("simulator: longitude %v out of range [-180, 180]", lon)
			}
			coords := fmt.Sprintf("%.6f,%.6f", lat, lon)
			stdout, stderr, err = d.runner.Run(ctx, "xcrun", "simctl", "location", udid, "set", coords)
		}

	default:
		return protocol.SimDebugResponse{}, fmt.Errorf("simulator: unsupported debug action %q", req.Action)
	}

	if err != nil {
		return protocol.SimDebugResponse{}, formatCmdError(opName, err, stderr)
	}
	return protocol.SimDebugResponse{
		UDID:   udid,
		Action: req.Action,
		Output: strings.TrimSpace(string(stdout)),
	}, nil
}
