package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type agent struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`
	Enabled      bool       `json:"enabled"`
	Online       bool       `json:"online"`
	LastSeenAt   *time.Time `json:"lastSeenAt"`
	Version      *string    `json:"version"`
	ClamdVersion *string    `json:"clamdVersion"`
	Roots        []string   `json:"roots"`
	Slots        int64      `json:"slots"`
	VersionHint  *string    `json:"versionHint"`
}

type schedule struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Cron       string   `json:"cron"`
	Paths      []string `json:"paths"`
	EndpointID *int64   `json:"endpointId"`
	AgentID    *int64   `json:"agentId"`
	Agent      *string  `json:"agent"`
	Enabled    bool     `json:"enabled"`
	EicarCheck bool     `json:"eicarCheck"`
	Skip       bool     `json:"skipUnchanged"`
	TimeZone   string   `json:"timeZone"`
	Window     *struct {
		Start string `json:"start"`
		End   string `json:"end"`
	} `json:"window"`
	Exclusions []string   `json:"exclusions"`
	LastRunAt  *time.Time `json:"lastRunAt"`
	LastFullAt *time.Time `json:"lastFullScanAt"`
	FullLate   bool       `json:"fullScanOverdue"`
	NextRunAt  *time.Time `json:"nextRunAt"`
}

// Repeatable --path.
type pathList []string

func (p *pathList) String() string     { return strings.Join(*p, ",") }
func (p *pathList) Set(v string) error { *p = append(*p, v); return nil }

func str(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func when(value *time.Time) string {
	if value == nil {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

const agentsHelp = "usage: clamctl agents list | enroll-code --out FILE [--uses N] [--ttl MINUTES] [--name NAME] [--allow LIST] | codes | revoke-code ID"

func (a *App) agents(ctx context.Context, options globals, args []string, client *apiClient) (int, error) {
	if len(args) > 0 {
		switch args[0] {
		case "enroll-code":
			return a.enrollCode(ctx, options, args[1:], client)
		case "codes":
			return a.enrollCodes(ctx, options, args[1:], client)
		case "revoke-code":
			if len(args) != 2 {
				return 2, usage(agentsHelp)
			}
			if _, err := strconv.ParseInt(args[1], 10, 64); err != nil {
				return 2, usage("revoke-code takes the numeric code ID from clamctl agents codes")
			}
			if err := client.request(ctx, "DELETE", "/agent-enrollments/"+args[1], nil, nil, "", nil, false); err != nil {
				return 1, err
			}
			return 0, a.output(options, map[string]any{"revoked": args[1]}, []string{"REVOKED"}, [][]string{{args[1]}})
		}
	}
	if len(args) != 1 || args[0] != "list" {
		return 2, usage(agentsHelp)
	}
	var values []agent
	if err := client.request(ctx, "GET", "/agents", nil, nil, "", &values, false); err != nil {
		return 1, err
	}
	rows := [][]string{}
	for _, v := range values {
		state := "offline"
		switch {
		case !v.Enabled:
			state = "disabled"
		case v.VersionHint != nil:
			state = "version mismatch"
		case v.Online:
			state = "online"
		}
		rows = append(rows, []string{fmt.Sprint(v.ID), v.Name, state, str(v.Version), strings.Join(v.Roots, ","), when(v.LastSeenAt)})
	}
	return 0, a.output(options, values, []string{"ID", "NAME", "STATE", "VERSION", "ROOTS", "LAST SEEN"}, rows)
}

func (a *App) cancelJob(ctx context.Context, options globals, args []string, client *apiClient) (int, error) {
	if len(args) != 1 {
		return 2, usage("usage: clamctl jobs cancel JOB_ID")
	}
	if err := validJobID(args[0]); err != nil {
		return 2, err
	}
	var value job
	if err := client.request(ctx, "POST", "/jobs/"+args[0]+"/cancel", nil, bytes.NewReader([]byte("{}")), "application/json", &value, false); err != nil {
		return 1, err
	}
	return 0, a.showJob(options, value)
}

func scheduleRows(values []schedule) [][]string {
	rows := [][]string{}
	for _, v := range values {
		where := "server"
		if v.Agent != nil {
			where = "agent:" + *v.Agent
		} else if v.EndpointID != nil {
			where = "endpoint:" + fmt.Sprint(*v.EndpointID)
		}
		window := ""
		if v.Window != nil {
			window = v.Window.Start + "-" + v.Window.End
		}
		files := "all"
		switch {
		case v.Skip && v.FullLate:
			files = "changed (full scan overdue)"
		case v.Skip:
			files = "changed"
		}
		rows = append(rows, []string{v.ID, v.Name, v.Cron, where, v.TimeZone, window, strconv.FormatBool(v.Enabled), strings.Join(v.Paths, ","), files, when(v.LastFullAt), when(v.NextRunAt)})
	}
	return rows
}

var scheduleHeaders = []string{"ID", "NAME", "CRON", "RUNS ON", "ZONE", "WINDOW", "ENABLED", "PATHS", "FILES", "LAST FULL SCAN", "NEXT RUN"}

func (a *App) schedules(ctx context.Context, options globals, args []string, client *apiClient) (int, error) {
	const help = "usage: clamctl schedules list | add NAME --cron EXPR --path P [--path P] [--agent NAME] [--zone TZ] [--window HH:MM-HH:MM] [--exclude P] [--eicar] [--skip-unchanged] | run|pause|resume|delete ID"
	if len(args) == 0 {
		return 2, usage(help)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return 2, usage(help)
		}
		var values []schedule
		if err := client.request(ctx, "GET", "/schedules", nil, nil, "", &values, false); err != nil {
			return 1, err
		}
		return 0, a.output(options, values, scheduleHeaders, scheduleRows(values))
	case "add":
		fs := flag.NewFlagSet("schedules add", flag.ContinueOnError)
		cron := fs.String("cron", "", "Five-field cron expression")
		agentName := fs.String("agent", "", "Run on this agent")
		eicar := fs.Bool("eicar", false, "Run the EICAR control with each run")
		skip := fs.Bool("skip-unchanged", false, "Skip files found clean since the last full scan; a full scan runs every month")
		zone := fs.String("zone", "", "IANA time zone for the cron fields and window (default: the server's)")
		window := fs.String("window", "", "Only start runs between HH:MM-HH:MM in that zone")
		var paths, excludes pathList
		fs.Var(&paths, "path", "Folder to scan; repeat for more")
		fs.Var(&excludes, "exclude", "Path or glob to skip; repeat for more")
		if err := parseFlags(args[1:], fs); err != nil {
			return 2, err
		}
		if fs.NArg() != 1 || *cron == "" || len(paths) == 0 {
			return 2, usage(help)
		}
		body := map[string]any{"name": fs.Arg(0), "cron": *cron, "paths": []string(paths), "eicarCheck": *eicar}
		if *skip {
			body["skipUnchanged"] = true
		}
		if *zone != "" {
			body["timeZone"] = *zone
		}
		if *window != "" {
			start, end, ok := strings.Cut(*window, "-")
			if !ok || start == "" || end == "" {
				return 2, usage("--window takes HH:MM-HH:MM, for example 22:00-06:00")
			}
			body["window"] = map[string]string{"start": start, "end": end}
		}
		if len(excludes) > 0 {
			body["exclusions"] = []string(excludes)
		}
		if *agentName != "" {
			body["agent"] = *agentName
		} else if options.Endpoint > 0 {
			body["endpointId"] = options.Endpoint
		}
		encoded, _ := json.Marshal(body)
		var value schedule
		if err := client.request(ctx, "POST", "/schedules", nil, bytes.NewReader(encoded), "application/json", &value, false); err != nil {
			return 1, err
		}
		return 0, a.output(options, value, scheduleHeaders, scheduleRows([]schedule{value}))
	case "run", "pause", "resume", "delete":
		if len(args) != 2 || !jobIDPattern.MatchString(args[1]) {
			return 2, usage(help)
		}
		id := args[1]
		switch args[0] {
		case "run":
			var result struct {
				Created int `json:"created"`
			}
			if err := client.request(ctx, "POST", "/schedules/"+id+"/run", nil, bytes.NewReader([]byte("{}")), "application/json", &result, false); err != nil {
				return 1, err
			}
			return 0, a.output(options, result, []string{"SCHEDULE", "JOBS QUEUED"}, [][]string{{id, fmt.Sprint(result.Created)}})
		case "delete":
			if err := client.request(ctx, "DELETE", "/schedules/"+id, nil, nil, "", nil, false); err != nil {
				return 1, err
			}
			return 0, a.output(options, map[string]any{"deleted": id}, []string{"DELETED"}, [][]string{{id}})
		default:
			encoded, _ := json.Marshal(map[string]bool{"enabled": args[0] == "resume"})
			var value schedule
			if err := client.request(ctx, "PATCH", "/schedules/"+id, nil, bytes.NewReader(encoded), "application/json", &value, false); err != nil {
				return 1, err
			}
			return 0, a.output(options, value, scheduleHeaders, scheduleRows([]schedule{value}))
		}
	default:
		return 2, usage(help)
	}
}

type enrollment struct {
	ID        int64      `json:"id"`
	Prefix    string     `json:"prefix"`
	UsesTotal int64      `json:"uses_total"`
	UsesLeft  int64      `json:"uses_left"`
	ExpiresAt *time.Time `json:"expires_at"`
	Name      *string    `json:"name"`
	CreatedBy string     `json:"created_by"`
	State     string     `json:"state"`
}

// enrollCode makes a code and writes it to a new file at mode 0600; the code is never printed.
func (a *App) enrollCode(ctx context.Context, options globals, args []string, client *apiClient) (int, error) {
	fs := flag.NewFlagSet("agents enroll-code", flag.ContinueOnError)
	out := fs.String("out", "", "New file to write the code to (mode 0600)")
	uses := fs.Int64("uses", 1, "How many hosts may enroll with it")
	ttl := fs.Int64("ttl", 60, "Minutes it stays valid (at most 1440)")
	name := fs.String("name", "", "Name the enrolled agent gets")
	allow := fs.String("allow", "", "AGENT_ALLOW to suggest to the host")
	if err := parseFlags(args, fs); err != nil {
		return 2, err
	}
	if fs.NArg() != 0 || *out == "" || *out == "-" {
		return 2, usage("enroll-code needs --out FILE: the code is a secret and is never printed")
	}
	body := map[string]any{"uses": *uses, "ttl_minutes": *ttl}
	if *name != "" {
		body["name"] = *name
	}
	if *allow != "" {
		body["allow"] = *allow
	}
	// Refuse an existing file before a code is made, so none is wasted.
	if _, err := os.Lstat(*out); err == nil || !errors.Is(err, os.ErrNotExist) {
		return 2, usage("--out must name a new file")
	}
	encoded, _ := json.Marshal(body)
	var made struct {
		ID        int64      `json:"id"`
		Code      string     `json:"code"`
		Prefix    string     `json:"prefix"`
		ExpiresAt *time.Time `json:"expires_at"`
		ServerURL string     `json:"server_url"`
	}
	if err := client.request(ctx, "POST", "/agent-enrollments", nil, bytes.NewReader(encoded), "application/json", &made, false); err != nil {
		return 1, err
	}
	if err := writeSecretFile(*out, made.Code+"\n"); err != nil {
		return 1, fmt.Errorf("the code was made (ID %d) but could not be saved: %v; revoke it with clamctl agents revoke-code %d", made.ID, err, made.ID)
	}
	server := made.ServerURL
	if server == "" {
		server = "https://SERVER:8080"
	}
	next := fmt.Sprintf("palisade agent enroll --server %s --code-file %s", server, filepath.Base(*out))
	result := map[string]any{"id": made.ID, "prefix": made.Prefix, "expiresAt": when(made.ExpiresAt), "file": *out, "next": next}
	return 0, a.output(options, result, []string{"ID", "PREFIX", "EXPIRES", "FILE", "ON THE AGENT HOST"}, [][]string{{fmt.Sprint(made.ID), made.Prefix + "...", when(made.ExpiresAt), *out, next}})
}

func writeSecretFile(path, value string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = file.WriteString(value); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func (a *App) enrollCodes(ctx context.Context, options globals, args []string, client *apiClient) (int, error) {
	if len(args) != 0 {
		return 2, usage(agentsHelp)
	}
	var values []enrollment
	if err := client.request(ctx, "GET", "/agent-enrollments", nil, nil, "", &values, false); err != nil {
		return 1, err
	}
	rows := [][]string{}
	for _, v := range values {
		rows = append(rows, []string{fmt.Sprint(v.ID), v.Prefix + "...", v.State, fmt.Sprintf("%d/%d", v.UsesTotal-v.UsesLeft, v.UsesTotal), when(v.ExpiresAt), str(v.Name), v.CreatedBy})
	}
	return 0, a.output(options, values, []string{"ID", "PREFIX", "STATE", "USED", "EXPIRES", "NAME", "BY"}, rows)
}
