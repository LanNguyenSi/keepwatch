package probes_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
	"github.com/LanNguyenSi/keepwatch/internal/execx/fake"
	"github.com/LanNguyenSi/keepwatch/internal/probes"
	"github.com/LanNguyenSi/keepwatch/internal/probes/probestest"
	"github.com/LanNguyenSi/keepwatch/internal/result"
)

func healthProbe(t *testing.T) probes.Probe { return prepare(t, "docker_health", nil) }

// healthDoc builds a docker inspect document for the containers ids. status
// gives the health status of container i: "" means no healthcheck (State has
// no Health), anything else is the Status text. mut may change the map of
// container i further.
func healthDoc(ids []string, status func(i int) string, mut func(i int, c map[string]any)) string {
	var list []map[string]any
	for i, id := range ids {
		state := map[string]any{"Status": "running", "Running": true}
		if s := status(i); s != "" {
			state["Health"] = map[string]any{"Status": s, "FailingStreak": 0, "Log": []any{}}
		}
		c := map[string]any{"Id": id, "Name": fmt.Sprintf("/c%03d", i), "State": state}
		if mut != nil {
			mut(i, c)
		}
		list = append(list, c)
	}
	b, _ := json.Marshal(list)
	return string(b)
}

func same(s string) func(int) string { return func(int) string { return s } }

// healthRun runs the probe on one inspect document for ids.
func healthRun(t *testing.T, ids []string, doc string) probes.Outcome {
	t.Helper()
	r := newRunner().AddResult(dockerPs, psOut(ids)).AddResult(inspectArgv(ids...), inline(doc, 0))
	return exec(healthProbe(t), r, probestest.FakeFS{})
}

func TestDockerHealthUnhealthy(t *testing.T) {
	ids := idsN(6)
	status := func(i int) string { return []string{"healthy", "unhealthy", "starting", "", "unhealthy", "none"}[i] }
	o := healthRun(t, ids, healthDoc(ids, status, nil))
	wantStatus(t, o, result.Fail)
	if got := subjects(o); !eq(got, []string{"c001", "c004"}) {
		t.Fatalf("subjects = %v", got)
	}
	for _, e := range o.Evidence {
		if e.Detail != "the healthcheck reports unhealthy" {
			t.Fatalf("detail = %q", e.Detail)
		}
	}
	wantSummary(t, o, "2 running container(s) report an unhealthy healthcheck: c001, c004")
	wantSummary(t, o, "1 still starting")
	wantSummary(t, o, "2 without a healthcheck") // no Health at all, and status "none"
}

func TestDockerHealthOneUnhealthyAmongHealthy(t *testing.T) {
	ids := idsN(3)
	o := healthRun(t, ids, healthDoc(ids, func(i int) string {
		if i == 2 {
			return "unhealthy"
		}
		return "healthy"
	}, nil))
	wantStatus(t, o, result.Fail)
	if got := subjects(o); !eq(got, []string{"c002"}) {
		t.Fatalf("subjects = %v", got)
	}
	wantSummary(t, o, "1 running container(s)")
}

func TestDockerHealthHealthy(t *testing.T) {
	ids := idsN(3)
	o := healthRun(t, ids, healthDoc(ids, same("healthy"), nil))
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "3 running container(s) with a healthcheck, none unhealthy")
	if len(o.Evidence) != 0 {
		t.Fatalf("evidence %+v", o.Evidence)
	}
	// without a healthcheck next to a healthy one: still a pass, said in the summary
	o = healthRun(t, ids, healthDoc(ids, func(i int) string { return []string{"healthy", "", ""}[i] }, nil))
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "1 running container(s) with a healthcheck, none unhealthy (2 without a healthcheck)")
}

func TestDockerHealthStarting(t *testing.T) {
	ids := idsN(2)
	// a container that is still starting is not a failure
	o := healthRun(t, ids, healthDoc(ids, same("starting"), nil))
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "2 running container(s) with a healthcheck, none unhealthy (2 still starting)")
	// starting next to unhealthy: the unhealthy one decides, the other is named
	o = healthRun(t, ids, healthDoc(ids, func(i int) string { return []string{"starting", "unhealthy"}[i] }, nil))
	wantStatus(t, o, result.Fail)
	wantSummary(t, o, "1 still starting")
}

func TestDockerHealthNoHealthcheckIsSkipped(t *testing.T) {
	ids := idsN(3)
	for name, doc := range map[string]string{
		"no Health":    healthDoc(ids, same(""), nil),
		"status none":  healthDoc(ids, same("none"), nil),
		"mixed absent": healthDoc(ids, func(i int) string { return []string{"", "none", ""}[i] }, nil),
	} {
		t.Run(name, func(t *testing.T) {
			o := healthRun(t, ids, doc)
			wantStatus(t, o, result.Skipped)
			wantSummary(t, o, "no running container has a healthcheck")
			wantSummary(t, o, "3 without a healthcheck")
		})
	}
	t.Run("no container is running", func(t *testing.T) {
		r := newRunner().AddResult(dockerPs, inline("", 0))
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Skipped)
		wantSummary(t, o, "no running container has a healthcheck")
		if len(r.Calls()) != 1 {
			t.Fatalf("calls = %v", r.Calls())
		}
	})
}

func TestDockerHealthNotInstalled(t *testing.T) {
	r := newRunner().AddError(dockerPs, execx.ErrNotFound)
	o := exec(healthProbe(t), r, probestest.FakeFS{})
	wantStatus(t, o, result.Skipped)
	wantSummary(t, o, `program "docker" is not installed`)
}

func TestDockerHealthDaemonUnreachable(t *testing.T) {
	r := newRunner().AddResult(dockerPs, execx.Result{ExitCode: 1, Stderr: []byte("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n")})
	o := exec(healthProbe(t), r, probestest.FakeFS{})
	wantStatus(t, o, result.Error)
	wantSummary(t, o, "docker daemon not reachable: docker ps exited with status 1: Cannot connect to the Docker daemon")
}

func TestDockerHealthPsFailures(t *testing.T) {
	commonFailures(t, healthProbe(t), dockerPs, "docker", probestest.FakeFS{})
	t.Run("a line that is no container id", func(t *testing.T) {
		r := newRunner().AddResult(dockerPs, inline("not-an-id\n", 0))
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "not a container id")
	})
}

func TestDockerHealthMalformedInspectOutput(t *testing.T) {
	ids := idsN(1)
	other := idsN(2)[1]
	good := healthDoc(ids, same("unhealthy"), nil)
	for name, doc := range map[string]string{
		"not JSON":       "unhealthy",
		"empty":          "",
		"an object":      `{"Id": "x"}`,
		"trailing data":  good + "[]",
		"array of nulls": "[null]",
		"other id":       healthDoc([]string{other}, same("healthy"), nil),
		"id twice":       healthDoc([]string{ids[0], ids[0]}, same("healthy"), nil),
		"no State":       healthDoc(ids, same("healthy"), func(_ int, c map[string]any) { delete(c, "State") }),
		"null State":     healthDoc(ids, same("healthy"), func(_ int, c map[string]any) { c["State"] = nil }),
		"Health without Status": healthDoc(ids, same("healthy"), func(_ int, c map[string]any) {
			c["State"].(map[string]any)["Health"] = map[string]any{"FailingStreak": 3}
		}),
		"null Status": healthDoc(ids, same("healthy"), func(_ int, c map[string]any) {
			c["State"].(map[string]any)["Health"] = map[string]any{"Status": nil}
		}),
		"unknown status":   healthDoc(ids, same("exploding"), nil),
		"status case":      healthDoc(ids, same("Unhealthy"), nil),
		"status not text":  strings.Replace(good, `"unhealthy"`, `7`, 1),
		"truncated output": good[:len(good)-3],
	} {
		t.Run(name, func(t *testing.T) {
			o := healthRun(t, ids, doc)
			wantStatus(t, o, result.Error)
		})
	}
	t.Run("the text of an unknown status is not repeated", func(t *testing.T) {
		o := healthRun(t, ids, healthDoc(ids, same("PWNED-status"), nil))
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "health status that is not understood")
		if strings.Contains(o.Summary, "PWNED") {
			t.Fatalf("summary %q repeats the inspect output", o.Summary)
		}
		wantSummary(t, o, "container 000000000000")
	})
	t.Run("exit status other than 0 or the no-such-container message", func(t *testing.T) {
		for name, res := range map[string]execx.Result{
			"exit 1, other message": {ExitCode: 1, Stderr: []byte("Error response from daemon: boom\n")},
			"exit 1, empty":         {ExitCode: 1},
			"exit 2":                {ExitCode: 2, Stdout: []byte(good)},
		} {
			r := newRunner().AddResult(dockerPs, psOut(ids)).AddResult(inspectArgv(ids...), res)
			o := exec(healthProbe(t), r, probestest.FakeFS{})
			if o.Status != result.Error {
				t.Errorf("%s: %s (%s)", name, o.Status, o.Summary)
			}
		}
	})
	t.Run("inspect cannot run", func(t *testing.T) {
		for name, add := range map[string]func(*fake.FakeRunner){
			"timeout": func(r *fake.FakeRunner) { r.AddError(inspectArgv(ids...), execx.ErrTimeout) },
			"truncated": func(r *fake.FakeRunner) {
				r.AddResult(inspectArgv(ids...), execx.Result{Stdout: []byte(good), Truncated: true})
			},
			"signaled": func(r *fake.FakeRunner) { r.AddResult(inspectArgv(ids...), execx.Result{ExitCode: -1, Signaled: true}) },
		} {
			r := newRunner().AddResult(dockerPs, psOut(ids))
			add(r)
			o := exec(healthProbe(t), r, probestest.FakeFS{})
			if o.Status != result.Error {
				t.Errorf("%s: %s (%s)", name, o.Status, o.Summary)
			}
		}
	})
	t.Run("fewer containers than asked for with exit 0", func(t *testing.T) {
		two := idsN(2)
		r := newRunner().AddResult(dockerPs, psOut(two)).AddResult(inspectArgv(two...), inline(healthDoc(two[:1], same("healthy"), nil), 0))
		wantStatus(t, exec(healthProbe(t), r, probestest.FakeFS{}), result.Error)
	})
}

func TestDockerHealthContainerGoneBetweenPsAndInspect(t *testing.T) {
	ids := idsN(2)
	gone := "Error response from daemon: No such container: " + ids[1] + "\n"
	run1 := func(status string) probes.Outcome {
		r := newRunner().AddResult(dockerPs, psOut(ids)).
			AddResult(inspectArgv(ids...), execx.Result{ExitCode: 1, Stdout: []byte(healthDoc(ids[:1], same(status), nil)), Stderr: []byte(gone)})
		return exec(healthProbe(t), r, probestest.FakeFS{})
	}
	o := run1("healthy")
	wantStatus(t, o, result.Pass)
	wantSummary(t, o, "1 container(s) stopped while they were examined")
	o = run1("unhealthy")
	wantStatus(t, o, result.Fail)
	if got := subjects(o); !eq(got, []string{"c000"}) {
		t.Fatalf("subjects = %v", got)
	}
	wantSummary(t, o, "1 container(s) stopped while they were examined")
	// the only container with a healthcheck vanished: nothing to judge
	o = run1("")
	wantStatus(t, o, result.Skipped)
	wantSummary(t, o, "1 container(s) stopped while they were examined")
}

func TestDockerHealthChunksAndTheCap(t *testing.T) {
	unhealthyFirst := func(i int) string {
		if i == 0 {
			return "unhealthy"
		}
		return "healthy"
	}
	t.Run("chunks of 25", func(t *testing.T) {
		ids := idsN(30)
		r := newRunner().AddResult(dockerPs, psOut(ids)).
			AddResult(inspectArgv(ids[:25]...), inline(healthDoc(ids[:25], same("healthy"), nil), 0)).
			AddResult(inspectArgv(ids[25:]...), inline(healthDoc(ids[25:], same("unhealthy"), nil), 0))
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Fail)
		if len(o.Evidence) != 5 {
			t.Fatalf("evidence %d", len(o.Evidence))
		}
		inspects := 0
		for _, c := range r.Calls() {
			switch c.Argv[1] {
			case "inspect":
				inspects++
			case "ps":
			default:
				t.Fatalf("docker %s is not a read", c.Argv[1])
			}
		}
		if inspects != 2 {
			t.Fatalf("%d inspect calls", inspects)
		}
	})
	t.Run("more than 500 containers is partial", func(t *testing.T) {
		ids := idsN(501)
		r := newRunner().AddResult(dockerPs, psOut(ids))
		for i := 0; i < 500; i += 25 {
			chunk := ids[i : i+25]
			r.AddResult(inspectArgv(chunk...), inline(healthDoc(chunk, func(j int) string {
				if i == 0 {
					return unhealthyFirst(j)
				}
				return "healthy"
			}, nil), 0))
		}
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "501 containers are running, only the first 500 were examined")
		wantSummary(t, o, "partial")
		if !eq(subjects(o), []string{"c000"}) {
			t.Fatalf("subjects %v", subjects(o))
		}
		for _, c := range r.Calls() {
			if c.Argv[1] == "inspect" && strings.Contains(strings.Join(c.Argv, " "), ids[500]) {
				t.Fatalf("the 501st container was inspected")
			}
		}
	})
	t.Run("more than 500 containers and nothing unhealthy is an error", func(t *testing.T) {
		ids := idsN(501)
		r := newRunner().AddResult(dockerPs, psOut(ids))
		for i := 0; i < 500; i += 25 {
			r.AddResult(inspectArgv(ids[i:i+25]...), inline(healthDoc(ids[i:i+25], same("healthy"), nil), 0))
		}
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Error)
		if len(o.Evidence) != 0 {
			t.Fatalf("evidence %+v", o.Evidence)
		}
	})
	t.Run("exactly 500 is fine", func(t *testing.T) {
		ids := idsN(500)
		r := newRunner().AddResult(dockerPs, psOut(ids))
		for i := 0; i < 500; i += 25 {
			r.AddResult(inspectArgv(ids[i:i+25]...), inline(healthDoc(ids[i:i+25], same("healthy"), nil), 0))
		}
		wantStatus(t, exec(healthProbe(t), r, probestest.FakeFS{}), result.Pass)
	})
	t.Run("a failing second chunk keeps the findings of the first", func(t *testing.T) {
		ids := idsN(30)
		r := newRunner().AddResult(dockerPs, psOut(ids)).
			AddResult(inspectArgv(ids[:25]...), inline(healthDoc(ids[:25], func(i int) string {
				if i == 3 {
					return "unhealthy"
				}
				return "healthy"
			}, nil), 0)).
			AddResult(inspectArgv(ids[25:]...), inline("garbage", 0))
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Error)
		wantSummary(t, o, "partial")
		if !eq(subjects(o), []string{"c003"}) {
			t.Fatalf("subjects %v", subjects(o))
		}
	})
	t.Run("many unhealthy containers are capped with their set", func(t *testing.T) {
		ids := idsN(150)
		r := newRunner().AddResult(dockerPs, psOut(ids))
		for i := 0; i < 150; i += 25 {
			r.AddResult(inspectArgv(ids[i:i+25]...), inline(healthDoc(ids[i:i+25], same("unhealthy"), func(j int, c map[string]any) {
				c["Name"] = fmt.Sprintf("/n%03d", i+j)
			}), 0))
		}
		o := exec(healthProbe(t), r, probestest.FakeFS{})
		wantStatus(t, o, result.Fail)
		wantCapped(t, o.Evidence, o.Set, 150)
		wantSummary(t, o, "150 running container(s)")
		wantSummary(t, o, "and 51 more")
	})
}

func TestDockerHealthContainerNamesAreSanitised(t *testing.T) {
	ids := idsN(3)
	names := []string{"/web-1", "/evil\nname\x1b[31m with spaces", "/" + strings.Repeat("a", 300)}
	o := healthRun(t, ids, healthDoc(ids, same("unhealthy"), func(i int, c map[string]any) { c["Name"] = names[i] }))
	wantStatus(t, o, result.Fail)
	if len(o.Evidence) != 3 {
		t.Fatalf("evidence %+v", o.Evidence)
	}
	bySubject := map[string]string{}
	for _, e := range o.Evidence {
		bySubject[e.Subject] = e.Detail
		if strings.ContainsAny(shown(e.Subject+e.Detail), "\n\x1b") {
			t.Fatalf("control character in %+v", e)
		}
	}
	if d, ok := bySubject["web-1"]; !ok || d != "the healthcheck reports unhealthy" {
		t.Fatalf("subjects %v, detail %q", subjects(o), d)
	}
	for _, id := range ids[1:] {
		d, ok := bySubject["id:"+id[:12]]
		if !ok || !strings.Contains(d, `name "`) || !strings.HasSuffix(d, "the healthcheck reports unhealthy") {
			t.Fatalf("subject for %s: %v", id[:12], subjects(o))
		}
	}
	// the probe does not cut the name: the report redacts the detail first and cuts it after
	if d := bySubject["id:"+ids[2][:12]]; !strings.Contains(d, strings.Repeat("a", 300)) {
		t.Fatalf("detail %q", d)
	}
	// the name of a healthy container never shows up
	o = healthRun(t, ids, healthDoc(ids, same("healthy"), func(i int, c map[string]any) { c["Name"] = names[i] }))
	wantStatus(t, o, result.Pass)
	if strings.Contains(o.Summary, "evil") {
		t.Fatalf("summary %q", o.Summary)
	}
}

func TestDockerHealthParamsAndPrograms(t *testing.T) {
	prepareErr(t, "docker_health", map[string]any{"names": []any{"web"}})
	k, _ := probes.Lookup("docker_health")
	if got := k.Programs(); !eq(got, []string{"docker"}) {
		t.Fatalf("Programs = %v", got)
	}
}

// docker_health and docker_exposure read the same containers the same way: a
// run of one must not depend on what the other does with the runner.
func TestDockerHealthReadsOnly(t *testing.T) {
	ids := idsN(2)
	r := newRunner().AddResult(dockerPs, psOut(ids)).AddResult(inspectArgv(ids...), inline(healthDoc(ids, same("unhealthy"), nil), 0))
	exec(healthProbe(t), r, probestest.FakeFS{})
	for _, c := range r.Calls() {
		if c.Argv[0] != "docker" || (c.Argv[1] != "ps" && c.Argv[1] != "inspect") {
			t.Fatalf("unexpected call %v", c.Argv)
		}
	}
	if len(r.Calls()) != 2 {
		t.Fatalf("calls = %v", r.Calls())
	}
}
