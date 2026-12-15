package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

const ckOK = `{"check_type":"terraform","summary":{"checkov_version":"3.4.15","passed":1,"failed":0,"parsing_errors":0,"skipped":0},"results":{"failed_checks":[],"skipped_checks":[],"passed_checks":[{"code_block":["keep-private"]}]}}`
const ckBlock = `{"check_type":"terraform","summary":{"checkov_version":"3.4.15","passed":0,"failed":1,"parsing_errors":0,"skipped":1},"results":{"failed_checks":[{"check_id":"CKV_1","check_name":"Check one","file_path":"/a.tf","file_line_range":[1,2]}],"skipped_checks":[{"check_id":"CKV_2","check_name":"Check two","file_path":"/b.tf","file_line_range":[3,8]}]}}`
const tvOK = `{"SchemaVersion":2,"Trivy":{"Version":"0.76.1"},"Results":[{"Target":"a.tf","Class":"config","MisconfSummary":{"Successes":7}}]}`
const tvDeny = `{"SchemaVersion":2,"Trivy":{"Version":"0.76.1"},"Results":[{"Target":"a.tf","Class":"config","MisconfSummary":{"Successes":4,"Failures":1},"Misconfigurations":[{"ID":"AWS-1","Severity":"HIGH","Status":"FAIL","Title":"Review bucket","CauseMetadata":{"StartLine":4,"Resource":"bucket.a","Code":{"Lines":[{"Content":"keep-private"}]}}}]}]}`

func TestIsolatedScan(t *testing.T) {
	count := 0
	reports, err := scanWith(context.Background(), t.TempDir(), func(_ context.Context, args []string) ([]byte, string, int, error) {
		count++
		all := strings.Join(args, " ")
		if uid, gid := os.Getuid(), os.Getgid(); uid >= 0 && gid >= 0 {
			if !strings.Contains(all, fmt.Sprintf(" --user %d:%d ", uid, gid)) {
				t.Fatal("missing caller identity")
			}
		}
		for _, part := range []string{"--network=none", "--read-only", "--cap-drop=ALL", ",dst=/work,readonly", "@sha256:"} {
			if !strings.Contains(all, part) {
				t.Fatal(part)
			}
		}
		if strings.Contains(all, checkovImage) {
			return []byte("[" + ckOK + "," + ckBlock + "]"), "", 1, nil
		}
		if !strings.Contains(all, trivyImage) {
			t.Fatal(all)
		}
		return []byte(tvDeny), "ERROR [misconfig] Falling back to embedded checks", 0, nil
	})
	if err != nil || count != 2 || len(reports) != 2 {
		t.Fatalf("%d %v", count, err)
	}
	ck, tv := reports[0], reports[1]
	if ck.Checks != 3 || len(ck.Findings) != 2 || !strings.Contains(ck.Findings[1].Message, "Skipped") || ck.Findings[0].Severity != Review || tv.Checks != 5 || tv.Findings[0].Severity != Deny {
		t.Fatal(reports)
	}
	b, _ := json.Marshal(reports)
	if strings.Contains(string(b), "keep-private") {
		t.Fatal("source appeared in report")
	}
	for _, pair := range []struct {
		level string
		want  Severity
	}{{"CRITICAL", Deny}, {"MEDIUM", Review}, {"LOW", Info}, {"UNKNOWN", Review}} {
		r, e := trivyReport([]byte(strings.Replace(tvDeny, "HIGH", pair.level, 1)), 0)
		if e != nil || r.Findings[0].Severity != pair.want {
			t.Fatal(pair, e)
		}
	}
}

func TestIncompleteScansCannotAllow(t *testing.T) {
	for _, bad := range []string{"", "[]", "null", "{}", strings.Replace(ckOK, "3.4.15", "0.0.0", 1), strings.Replace(ckOK, `"parsing_errors":0`, `"parsing_errors":1`, 1), strings.Replace(ckOK, `"failed":0`, `"failed":1`, 1), ckBlock} {
		if _, err := checkovReport([]byte(bad), 0); err == nil {
			t.Errorf("accepted incomplete Checkov result %s", bad)
		}
	}
	for _, bad := range []string{"", "{}", strings.Replace(tvOK, "7", "0", 1), strings.Replace(tvOK, "Successes", "Exceptions", 1), strings.Replace(tvDeny, "HIGH", "unrecognized", 1), strings.Replace(tvDeny, `"Failures":1`, `"Failures":2`, 1)} {
		if _, err := trivyReport([]byte(bad), 0); err == nil {
			t.Errorf("accepted incomplete Trivy result %s", bad)
		}
	}
	for _, fail := range []string{"start", "module", "exit"} {
		r, err := scanWith(context.Background(), t.TempDir(), func(_ context.Context, a []string) ([]byte, string, int, error) {
			if strings.Contains(strings.Join(a, " "), checkovImage) {
				return []byte(ckOK), "", 0, nil
			}
			if fail == "module" {
				return []byte(tvOK), "ERROR [terraform evaluator] Failed to load module", 0, nil
			}
			if fail == "exit" {
				return []byte(tvOK), "", 125, nil
			}
			return nil, "", 0, errors.New("couldn't start")
		})
		if err == nil || r != nil {
			t.Errorf("accepted %s", fail)
		}
	}
}
