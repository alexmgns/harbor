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

package scan

import (
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/jobservice/job"
	"github.com/goharbor/harbor/src/pkg/robot/model"
	"github.com/goharbor/harbor/src/pkg/scan/dao/scanner"
	v1 "github.com/goharbor/harbor/src/pkg/scan/rest/v1"
	mockjobservice "github.com/goharbor/harbor/src/testing/jobservice"
	v1testing "github.com/goharbor/harbor/src/testing/pkg/scan/rest/v1"
)

func TestJobPassesSnapshotArguments(t *testing.T) {
	registration := &scanner.Registration{
		UUID:           "scanner",
		Name:           "Trivy",
		URL:            "http://adapter:8080",
		TrivyArguments: `--format cyclonedx --ignorefile "/a b"`,
	}
	registrationJSON, err := registration.ToJSON()
	require.NoError(t, err)
	request := &v1.ScanRequest{
		Registry: &v1.Registry{URL: "http://core:8080"},
		Artifact: &v1.Artifact{
			Repository: "project/image",
			Digest:     "sha256:abc",
			MimeType:   v1.MimeTypeOCIArtifact,
		},
	}
	requestJSON, err := request.ToJSON()
	require.NoError(t, err)
	robot := &model.Robot{Name: "robot", Secret: "test-token"}
	robotJSON, err := robot.ToJSON()
	require.NoError(t, err)
	params := job.Parameters{
		JobParamRegistration: registrationJSON,
		JobParameterRequest:  requestJSON,
		JobParameterMimes:    []any{v1.MimeTypeNativeReport},
		JobParameterAuthType: "Basic",
		JobParameterRobot:    robotJSON,
	}
	// The submitted registration is a snapshot, independent of later settings edits.
	registration.TrivyArguments = "--format json"
	client := &v1testing.Client{}
	client.On("SubmitScan", mock.MatchedBy(func(req *v1.ScanRequest) bool {
		require.Equal(t, []string{"--format", "cyclonedx", "--ignorefile", "/a b"}, req.TrivyArguments)
		require.NotEmpty(t, req.Registry.Authorization)
		return true
	})).Return(&v1.ScanResponse{ID: "adapter-job"}, nil).Once()
	pool := &v1testing.ClientPool{}
	pool.On("Get", mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(client, nil).Once()
	previousPool := v1.DefaultClientPool
	v1.DefaultClientPool = pool
	t.Cleanup(func() { v1.DefaultClientPool = previousPool })
	ctx := &mockjobservice.MockJobContext{}
	ctx.On("OPCommand").Return(job.NilCommand, false).Twice()
	// Stop after submission, before report postprocessing: no database is needed.
	ctx.On("OPCommand").Return(job.StopCommand, true)
	require.NoError(t, (&Job{}).Run(ctx, params))
	client.AssertExpectations(t)
	pool.AssertExpectations(t)
}
