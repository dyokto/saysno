package report

import "testing"

func TestTri(t *testing.T) {
	if And() != Pass || And(Pass, Unknown) != Unknown || And(Unknown, Fail) != Fail {
		t.Error("And")
	}
	if Or() != Fail || Or(Fail, Unknown) != Unknown || Or(Unknown, Pass) != Pass {
		t.Error("Or")
	}
	if Not(Pass) != Fail || Not(Fail) != Pass || Not(Unknown) != Unknown {
		t.Error("Not")
	}
}

func TestExitCode(t *testing.T) {
	if Allowed.ExitCode() != 0 || Denied.ExitCode() != 1 || CannotEvaluate.ExitCode() != 2 || Verdict("").ExitCode() != 2 {
		t.Error("exit codes")
	}
}

func TestWrapText(t *testing.T) {
	if got := wrapText("aaa bbb ccc", 7, ">"); got != "aaa bbb\n>ccc" {
		t.Errorf("%q", got)
	}
}
