package probes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/LanNguyenSi/keepwatch/internal/execx"
)

// The two kinds that look at the running containers (docker_exposure and
// docker_health) read them the same way: docker ps for the ids, docker inspect
// in chunks for the details. Everything here only reads; nothing writes to
// Docker.

var hexID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// runningContainers lists the ids of the running containers with docker ps.
//
// The returned Outcome is non-nil when the list could not be read: skipped
// when docker is not installed, error for every other reason (the daemon does
// not answer, the output is no list of container ids). With more than
// maxDockerContainers running, ids holds the first maxDockerContainers and
// capCause says so; the caller must turn that into an error, since the
// rest was not examined.
func runningContainers(ctx context.Context, env *Env) (ids []string, capCause string, out *Outcome) {
	res, out := run(ctx, env, []string{"docker", "ps", "-q", "--no-trunc"}, 30*time.Second)
	if out != nil {
		return nil, "", out
	}
	if res.ExitCode != 0 {
		return nil, "", errorOutcome("docker daemon not reachable: %s", unexpectedExit("docker ps", res).Summary)
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if line == "" {
			continue
		}
		if !hexID.MatchString(line) {
			return nil, "", errorOutcome("docker ps printed \"%s\", not a container id", line)
		}
		ids = append(ids, line)
	}
	if len(ids) > maxDockerContainers {
		capCause = fmt.Sprintf("%d containers are running, only the first %d were examined", len(ids), maxDockerContainers)
		ids = ids[:maxDockerContainers]
	}
	return ids, capCause, nil
}

// inspectEach reads the containers with docker inspect, inspectChunk at a time,
// decodes every element as T and passes it to visit. idOf gives the id of a
// decoded element. It returns how many containers vanished between docker ps
// and docker inspect and, when the inspection could not be completed, the
// cause (the elements visited before are not undone). A visit that returns an
// error ends the run with that error as the cause.
func inspectEach[T any](ctx context.Context, env *Env, ids []string, idOf func(T) string, visit func(T) error) (gone int, cause string) {
	for len(ids) > 0 {
		n := min(inspectChunk, len(ids))
		g, c := inspectChunkOf(ctx, env, ids[:n], idOf, visit)
		if c != "" {
			return gone, c
		}
		gone += g
		ids = ids[n:]
	}
	return gone, ""
}

// inspectChunkOf reads one chunk of containers. It returns how many vanished
// and, when the chunk could not be read, the cause.
func inspectChunkOf[T any](ctx context.Context, env *Env, ids []string, idOf func(T) string, visit func(T) error) (int, string) {
	argv := append([]string{"docker", "inspect", "--type", "container", "--"}, ids...)
	res, out := runWith(ctx, env, argv, execx.Opts{Timeout: 60 * time.Second, MaxOutput: inspectMaxOutput}, false)
	if out != nil {
		return 0, out.Summary
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	switch res.ExitCode {
	case 0:
	case 1:
		if !onlyNoSuchContainer(string(res.Stderr), want) {
			return 0, unexpectedExit("docker inspect", res).Summary
		}
	default:
		return 0, unexpectedExit("docker inspect", res).Summary
	}
	var list []T
	dec := json.NewDecoder(bytes.NewReader(res.Stdout))
	if err := dec.Decode(&list); err != nil || dec.More() {
		return 0, "docker inspect printed output that is not a JSON array of containers"
	}
	seen := map[string]bool{}
	for _, c := range list {
		id := idOf(c)
		if !want[id] || seen[id] {
			return 0, "docker inspect printed a container that was not asked for"
		}
		seen[id] = true
		if err := visit(c); err != nil {
			return 0, fmt.Sprintf("container %s: %v", id[:12], err)
		}
	}
	gone := len(ids) - len(list)
	if res.ExitCode == 0 && gone != 0 {
		return 0, "docker inspect printed fewer containers than asked for"
	}
	return gone, ""
}
