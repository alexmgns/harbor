// Copyright Project Harbor Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package arguments

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	t.Setenv("TRIVY_TEST_VALUE", "must-not-expand")
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{"", []string{}},
		{"  \n \t", []string{}},
		{"--format cyclonedx", []string{"--format", "cyclonedx"}},
		{`--format=cyclonedx --ignorefile "/tmp/a b"`, []string{"--format=cyclonedx", "--ignorefile", "/tmp/a b"}},
		{`--ignorefile '$TRIVY_TEST_VALUE'`, []string{"--ignorefile", "$TRIVY_TEST_VALUE"}},
		{"--ignorefile '$(touch /tmp/not-executed)'", []string{"--ignorefile", "$(touch /tmp/not-executed)"}},
		{"--new-engine-option future-value", []string{"--new-engine-option", "future-value"}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			got, err := Parse(tc.input)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestParseRejectsInvalidArguments(t *testing.T) {
	for _, input := range []string{
		`--format "cyclonedx`,
		"--format cyclonedx; touch /tmp/not-executed",
		"--format cyclonedx | cat",
		"--output other.json",
		"--output=other.json",
		"-oother.json",
		"-- --output other.json",
		"--format\x00json",
	} {
		t.Run(input, func(t *testing.T) {
			_, err := Parse(input)
			require.Error(t, err)
		})
	}
}
