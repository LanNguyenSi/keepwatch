package probes

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/LanNguyenSi/keepwatch/internal/result"
)

// dockerHealth fails for every running container whose healthcheck reports
// unhealthy. A container that cannot answer its own healthcheck is a site that
// is down while the container still "runs", which no systemd unit and no port
// check notices.
//
// It takes no parameters. It lists the running containers with docker ps and
// reads them with docker inspect, in the same way as docker_exposure (at most
// 500 containers, 25 per inspect call), and looks at State.Health.Status of
// each:
//
//	unhealthy   one failing item, the subject is the container name
//	healthy     counts as passing
//	starting    counts as passing and is named in the summary: the first checks
//	            have not finished (or the start period is not over), which is
//	            not a failure yet
//	no healthcheck (State.Health absent, or status "none")
//	            not judged, counted in the summary
//
// With no running container that has a healthcheck the check is skipped. A
// container name that docker allows but the report must not take over as it is
// (anything outside letters, digits, "_", "." and "-", or longer than 128
// characters) is replaced in the subject by "id:" and the first 12 characters
// of the container id, and the detail gives the name; the same rule as for
// docker_exposure. A container that stopped between docker ps and docker
// inspect is left out and counted in the summary.
//
// Without the docker program the check is skipped. A daemon that does not answer,
// output that is not understood (also an inspect entry without a State, or a
// health status that is none of the known ones), or more than 500 running
// containers make the status error; the unhealthy containers found before are
// kept as evidence and the summary says the picture is partial. The check only
// reads: it never starts, stops or restarts a container.
type dockerHealth struct{}

func (dockerHealth) Name() string       { return "docker_health" }
func (dockerHealth) Programs() []string { return []string{"docker"} }

func (dockerHealth) Prepare(params map[string]any) (Probe, error) {
	p := newParams(params)
	if err := p.err(); err != nil {
		return nil, err
	}
	return healthProbe{}, nil
}

type healthProbe struct{}

// healthInspected is the part of docker inspect that docker_health reads.
type healthInspected struct {
	ID    string `json:"Id"`
	Name  string `json:"Name"`
	State *struct {
		Health *struct {
			Status *string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

func (healthProbe) Run(ctx context.Context, env *Env) Outcome {
	ids, capCause, out := runningContainers(ctx, env)
	if out != nil {
		return *out
	}
	var causes []string
	if capCause != "" {
		causes = append(causes, capCause)
	}
	var ev []result.Evidence
	healthy, starting, without := 0, 0, 0
	gone, cause := inspectEach(ctx, env, ids, func(c healthInspected) string { return c.ID }, func(c healthInspected) error {
		if c.State == nil {
			return errors.New("inspect output lacks State")
		}
		if c.State.Health == nil {
			without++
			return nil
		}
		if c.State.Health.Status == nil {
			return errors.New("inspect output lacks the health status")
		}
		switch *c.State.Health.Status {
		case "none":
			without++
		case "healthy":
			healthy++
		case "starting":
			starting++
		case "unhealthy":
			subject, detail := containerSubjectOf(c.ID, c.Name)
			ev = append(ev, result.Evidence{Subject: subject, Detail: detail + "the healthcheck reports unhealthy"})
		default:
			return errors.New("inspect output has a health status that is not understood")
		}
		return nil
	})
	if cause != "" {
		causes = append(causes, cause)
	}

	var notes []string
	if starting > 0 {
		notes = append(notes, fmt.Sprintf("%d still starting", starting))
	}
	if without > 0 {
		notes = append(notes, fmt.Sprintf("%d without a healthcheck", without))
	}
	if gone > 0 {
		notes = append(notes, fmt.Sprintf("%d container(s) stopped while they were examined", gone))
	}
	noteText := ""
	if len(notes) > 0 {
		noteText = " (" + strings.Join(notes, "; ") + ")"
	}

	switch {
	case len(causes) > 0:
		shown, _, set := limitEvidence(ev)
		o := partialError(causes, ev)
		o.Evidence, o.Set = shown, set
		return o
	case len(ev) > 0:
		shown, hidden, set := limitEvidence(ev)
		return Outcome{
			Status:   result.Fail,
			Summary:  fmt.Sprintf("%d running container(s) report an unhealthy healthcheck: %s", len(ev), subjectList(shown, 5)) + noteText + moreNote(hidden),
			Evidence: shown,
			Set:      set,
		}
	case healthy+starting == 0:
		return Outcome{Status: result.Skipped, Summary: "no running container has a healthcheck, check skipped" + noteText}
	}
	return Outcome{Status: result.Pass, Summary: fmt.Sprintf("%d running container(s) with a healthcheck, none unhealthy", healthy+starting) + noteText}
}
