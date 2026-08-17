/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package statemanager

import (
	"reflect"
	"testing"
)

func TestHandoffQueueCommitsInTwoPhases(t *testing.T) {
	var events []string
	manager := &Manager{}
	manager.appendQueue(false, QueueItem{Commit: func() error {
		events = append(events, "before")
		return nil
	}})
	manager.appendQueue(true, QueueItem{Commit: func() error {
		events = append(events, "after")
		return nil
	}})

	if err := manager.CommitBeforeHandoff(); err != nil {
		t.Fatal(err)
	}
	if got, want := events, []string{"before"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("before-handoff events = %v, want %v", got, want)
	}
	if err := manager.CommitAfterHandoff(); err != nil {
		t.Fatal(err)
	}
	if got, want := events, []string{"before", "after"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after-handoff events = %v, want %v", got, want)
	}
}

func TestHandoffRollbackDoesNotUndoCommittedLegacyState(t *testing.T) {
	var events []string
	manager := &Manager{}
	manager.appendQueue(false, QueueItem{Rollback: func() error {
		events = append(events, "legacy-rollback")
		return nil
	}})
	manager.appendQueue(true, QueueItem{Rollback: func() error {
		events = append(events, "handoff-rollback")
		return nil
	}})

	if err := manager.CommitBeforeHandoff(); err != nil {
		t.Fatal(err)
	}
	if err := manager.RollbackAfterHandoff(); err != nil {
		t.Fatal(err)
	}
	if got, want := events, []string{"handoff-rollback"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("rollback events = %v, want %v", got, want)
	}
}
