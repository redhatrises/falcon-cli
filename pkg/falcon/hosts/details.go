// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package hosts

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	hostsapi "github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/runtime"
)

// invalidIDMessage matches the error PostDeviceDetailsV2 reports for each
// requested ID that has no host record, e.g. "invalid device id [abc]".
var invalidIDMessage = regexp.MustCompile(`^invalid device id \[[^\]]*\]$`)

// detailsBadRequest is the HTTP 400 response of PostDeviceDetailsV2 with its
// body decoded. gofalcon has no reader for this status, so without it the body,
// which still lists the hosts that were found, would be discarded.
type detailsBadRequest struct {
	Payload *models.DeviceapiDeviceDetailsResponseSwagger
}

// Code returns the HTTP status, so falcon.StatusCode recognizes the error.
func (e *detailsBadRequest) Code() int { return http.StatusBadRequest }

// Error reports the API's error messages.
func (e *detailsBadRequest) Error() string {
	msgs := make([]string, 0, len(e.Payload.Errors))
	for _, apiErr := range e.Payload.Errors {
		if apiErr != nil && apiErr.Message != nil {
			msgs = append(msgs, *apiErr.Message)
		}
	}
	return fmt.Sprintf("[POST /devices/entities/devices/v2][400] %s", strings.Join(msgs, "; "))
}

// onlyUnknownIDs reports whether every error in the response is an unknown
// device ID, so the hosts in Resources are a complete answer for the rest.
func (e *detailsBadRequest) onlyUnknownIDs() bool {
	if len(e.Payload.Errors) == 0 {
		return false
	}
	for _, apiErr := range e.Payload.Errors {
		if apiErr == nil || apiErr.Message == nil || !invalidIDMessage.MatchString(*apiErr.Message) {
			return false
		}
	}
	return true
}

// detailsReader decodes the HTTP 400 body of PostDeviceDetailsV2 into a
// detailsBadRequest and leaves every other status to the generated reader.
type detailsReader struct {
	runtime.ClientResponseReader
}

// ReadResponse implements runtime.ClientResponseReader.
func (r detailsReader) ReadResponse(resp runtime.ClientResponse, consumer runtime.Consumer) (any, error) {
	if resp.Code() != http.StatusBadRequest {
		return r.ClientResponseReader.ReadResponse(resp, consumer)
	}
	payload := &models.DeviceapiDeviceDetailsResponseSwagger{}
	if err := consumer.Consume(resp.Body(), payload); err != nil {
		return nil, runtime.NewAPIError("[POST /devices/entities/devices/v2] PostDeviceDetailsV2", resp, resp.Code())
	}
	return nil, &detailsBadRequest{Payload: payload}
}

// withDetailsReader installs detailsReader on a PostDeviceDetailsV2 call.
func withDetailsReader(op *runtime.ClientOperation) {
	op.Reader = detailsReader{ClientResponseReader: op.Reader}
}

// Ensure the option has the generated ClientOption type.
var _ hostsapi.ClientOption = withDetailsReader
