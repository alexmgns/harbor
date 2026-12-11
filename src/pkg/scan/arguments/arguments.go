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
	"fmt"
	"strings"

	"github.com/mattn/go-shellwords"
)

// Parse splits command-line arguments without evaluating shell expressions.
// The adapter owns the output file and supplies the final artifact target.
func Parse(value string) ([]string, error) {
	if strings.ContainsRune(value, '\x00') {
		return nil, fmt.Errorf("custom Trivy arguments cannot contain NUL characters")
	}
	p := shellwords.NewParser()
	p.ParseEnv = false
	p.ParseBacktick = false
	args, err := p.Parse(value)
	if err != nil {
		return nil, fmt.Errorf("invalid custom Trivy arguments: %w", err)
	}
	if p.Position >= 0 {
		return nil, fmt.Errorf("custom Trivy arguments do not support shell operators; quote literal values")
	}
	for _, arg := range args {
		if arg == "--" || arg == "--output" || strings.HasPrefix(arg, "--output=") ||
			strings.HasPrefix(arg, "-o") {
			return nil, fmt.Errorf("custom Trivy arguments cannot override the report output file or end flag parsing")
		}
	}
	return args, nil
}
