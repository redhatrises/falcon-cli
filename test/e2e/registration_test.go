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

package e2e_test

import (
	"net/http"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	awsQueryPath      = "/cloud-security-registration-aws/queries/account/v1"
	awsEntitiesPath   = "/cloud-security-registration-aws/entities/account/v1"
	azureListPath     = "/cloud-connect-cspm-azure/entities/account/v1"
	azureEntitiesPath = "/cloud-security-registration-azure/entities/registrations/v1"
	gcpListPath       = "/cloud-connect-cspm-gcp/entities/account/v1"
	gcpEntitiesPath   = "/cloud-security-registration-google-cloud/entities/registrations/v1"
	ociListPath       = "/cloud-security-registration-oci/combined/accounts/v1"
	ociEntitiesPath   = "/cloud-security-registration-oci/entities/accounts/v1"
)

var _ = Describe("falcon fcs registration", Label("fcs", "registration"), func() {

	Describe("aws", func() {
		listRoutes := []route{
			{method: http.MethodGet, prefix: awsQueryPath, fixture: "aws_accounts_query.json"},
			{method: http.MethodGet, prefix: awsEntitiesPath, fixture: "aws_accounts.json"},
		}

		It("lists accounts as a table", func() {
			server, log := newRecordingServer(listRoutes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"ACCOUNT_ID", "ACCOUNT_NAME", "TYPE", "ENVIRONMENT", "STATUS", "CSPM"},
				[]string{"111122223333", "prod-payments", "commercial", "production", "cspm", "enabled"},
				[]string{"444455556666", "sandbox", "commercial", "development", "unknown", "disabled"},
			)
			reqs := log.all()
			Expect(reqs).To(HaveLen(2))
			Expect(reqs[0].query.Get("limit")).To(Equal("100"))
			Expect(reqs[1].query["ids"]).To(ConsistOf("111122223333", "444455556666"))
		})

		It("lists accounts as JSON", func() {
			server := newMockServer(listRoutes)
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("account_name", "prod-payments"))
		})

		It("skips the entity lookup when no accounts are registered", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: awsQueryPath, fixture: "meta_only.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out, []string{"ACCOUNT_ID", "ACCOUNT_NAME", "TYPE", "ENVIRONMENT", "STATUS", "CSPM"})
			Expect(log.all()).To(HaveLen(1))
		})

		It("gets accounts by ID", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: awsEntitiesPath, fixture: "aws_account_single.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "get", "--ids", "777788889999")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"ACCOUNT_ID", "ACCOUNT_NAME", "TYPE", "ENVIRONMENT", "STATUS", "CSPM"},
				[]string{"777788889999", "analytics", "commercial", "production", "cspm", "enabled"},
			)
			Expect(log.last().query["ids"]).To(Equal([]string{"777788889999"}))
		})

		It("creates an account registration", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: awsEntitiesPath, fixture: "aws_account_single.json", status: http.StatusCreated},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "create", "--account-id", "777788889999")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Registered AWS account: 777788889999 (analytics)\n"))
			body := decodeBody(log.last().body)
			resources, ok := body["resources"].([]any)
			Expect(ok).To(BeTrue(), log.last().body)
			Expect(resources).To(ConsistOf(And(
				HaveKeyWithValue("account_id", "777788889999"),
				HaveKeyWithValue("account_type", "single"),
			)))
		})

		It("updates an account registration", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPatch, prefix: awsEntitiesPath, fixture: "aws_account_single.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "update", "--account-id", "777788889999")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Updated AWS account: 777788889999\n"))
			Expect(log.last().body).To(ContainSubstring(`"account_id":"777788889999"`))
		})

		It("deletes account registrations", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: awsEntitiesPath, fixture: "meta_only.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "aws", "delete", "--ids", "111122223333,444455556666")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 2 AWS account registration(s)\n"))
			Expect(log.last().query["ids"]).To(Equal([]string{"111122223333", "444455556666"}))
		})
	})

	Describe("azure", func() {
		It("lists tenants as a table", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodGet, prefix: azureListPath, fixture: "azure_accounts.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "azure", "list", "--limit", "10")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"TENANT_ID", "ACCOUNT_TYPE", "CLIENT_ID", "STATUS"},
				[]string{"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "commercial", "99999999-8888-4777-8666-555555555555", "Healthy"},
				[]string{"ffffffff-eeee-4ddd-8ccc-bbbbbbbbbbbb", "gov", "12121212-3434-4565-8787-909090909090", "registered"},
			)
			Expect(log.last().query.Get("limit")).To(Equal("10"))
		})

		It("lists tenants as JSON", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: azureListPath, fixture: "azure_accounts.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "azure", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("tenant_name", "Contoso"))
		})

		It("creates a tenant registration", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: azureEntitiesPath, fixture: "azure_registration_create.json", status: http.StatusCreated},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "azure", "create", "--tenant-id", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Registered Azure tenant: aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n"))
			body := decodeBody(log.last().body)
			Expect(body["resource"]).To(HaveKeyWithValue("tenant_id", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
		})

		It("deletes tenant registrations", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: azureEntitiesPath, fixture: "azure_registration_delete.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "azure", "delete", "--tenant-ids", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 1 Azure registration(s)\n"))
			Expect(log.last().query["tenant_ids"]).To(Equal([]string{"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"}))
		})
	})

	Describe("gcp", func() {
		It("lists projects as a table", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: gcpListPath, fixture: "gcp_accounts.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "gcp", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			lines := tableRows(out)
			Expect(lines).To(Equal([][]string{
				{"DISPLAY_NAME", "PROJECT_ID", "CSPM", "STATUS"},
				{"Analytics", "Prod", "analytics-prod-123456", "enabled", "Healthy"},
				{"ML", "Sandbox", "ml-sandbox-654321", "disabled", "registered"},
			}), out)
		})

		It("lists projects as JSON", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: gcpListPath, fixture: "gcp_accounts.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "gcp", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[1]).To(HaveKeyWithValue("project_id", "ml-sandbox-654321"))
		})

		It("creates a project registration", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: gcpEntitiesPath, fixture: "gcp_registration.json", status: http.StatusCreated},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "gcp", "create",
				"--entity-id", "123456789012", "--infra-project-id", "falcon-infra-project")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Registered GCP project: falcon-infra-project\n"))
			body := decodeBody(log.last().body)
			resources, ok := body["resources"].([]any)
			Expect(ok).To(BeTrue(), log.last().body)
			Expect(resources).To(ConsistOf(And(
				HaveKeyWithValue("entity_id", ConsistOf("123456789012")),
				HaveKeyWithValue("infra_project_id", "falcon-infra-project"),
				HaveKeyWithValue("deployment_method", "service_account"),
			)))
		})

		It("deletes registrations with a single comma-joined ids parameter", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: gcpEntitiesPath, fixture: "gcp_registration.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "gcp", "delete", "--ids", "reg-1", "--ids", "reg-2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 2 GCP registration(s)\n"))
			Expect(log.last().query["ids"]).To(Equal([]string{"reg-1,reg-2"}))
		})
	})

	Describe("oci", func() {
		It("lists tenancies as a table", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: ociListPath, fixture: "oci_accounts.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "oci", "list")
			Expect(err).NotTo(HaveOccurred(), out)
			expectRows(out,
				[]string{"REGISTRATION_ID", "HOME_REGION", "STATUS"},
				[]string{"reg-oci-0001", "us-ashburn-1", "Active"},
				[]string{"reg-oci-0002", "eu-frankfurt-1", "Inactive"},
			)
		})

		It("lists tenancies as JSON", func() {
			server := newMockServer([]route{
				{method: http.MethodGet, prefix: ociListPath, fixture: "oci_accounts.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "oci", "list", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			items := parseJSONArray(out)
			Expect(items).To(HaveLen(2))
			Expect(items[0]).To(HaveKeyWithValue("tenancy_name", "acme-oci"))
		})

		It("creates a tenancy registration", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodPost, prefix: ociEntitiesPath, fixture: "oci_account_create.json", status: http.StatusCreated},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "oci", "create",
				"--tenancy-ocid", "ocid1.tenancy.oc1..aaaaaaaaexampleexampleexample03",
				"--home-region", "us-ashburn-1", "--user-email", "admin@example.com")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Registered OCI tenancy: ocid1.tenancy.oc1..aaaaaaaaexampleexampleexample03\n"))
			body := decodeBody(log.last().body)
			resources, ok := body["resources"].([]any)
			Expect(ok).To(BeTrue(), log.last().body)
			Expect(resources).To(ConsistOf(And(
				HaveKeyWithValue("tenancy_ocid", "ocid1.tenancy.oc1..aaaaaaaaexampleexampleexample03"),
				HaveKeyWithValue("home_region", "us-ashburn-1"),
				HaveKeyWithValue("user_email", "admin@example.com"),
			)))
		})

		It("deletes tenancy registrations", func() {
			server, log := newRecordingServer([]route{
				{method: http.MethodDelete, prefix: ociEntitiesPath, fixture: "meta_only.json"},
			})
			defer server.Close()
			f, stdout := newTestFactory(server)

			out, err := runFCS(f, stdout, "registration", "oci", "delete", "--ids", "reg-oci-0001")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(Equal("Deleted 1 OCI registration(s)\n"))
			Expect(log.last().query["ids"]).To(Equal([]string{"reg-oci-0001"}))
		})
	})

	It("requires the identifying flag on every create and delete", func() {
		server := newMockServer(nil)
		defer server.Close()
		f, stdout := newTestFactory(server)

		for _, args := range [][]string{
			{"registration", "aws", "create"},
			{"registration", "aws", "update"},
			{"registration", "aws", "delete"},
			{"registration", "azure", "create"},
			{"registration", "azure", "delete"},
			{"registration", "gcp", "create", "--entity-id", "1"},
			{"registration", "gcp", "delete"},
			{"registration", "oci", "create", "--home-region", "r", "--user-email", "e"},
			{"registration", "oci", "delete"},
		} {
			_, err := runFCS(f, stdout, args...)
			Expect(err).To(MatchError(ContainSubstring("required flag(s)")), "%v", args)
		}
	})

	DescribeTable("reports API failures through HandleAPIError",
		runAPIErrorCase,
		Entry("aws list query 503", apiErrorCase{
			args:      []string{"registration", "aws", "list"},
			routes:    []route{{method: http.MethodGet, prefix: awsQueryPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "query AWS accounts",
			fragment:  serverErrorMsg,
		}),
		Entry("aws list entity fetch 503", apiErrorCase{
			args: []string{"registration", "aws", "list"},
			routes: []route{
				{method: http.MethodGet, prefix: awsQueryPath, fixture: "aws_accounts_query.json"},
				{method: http.MethodGet, prefix: awsEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable},
			},
			operation: "get AWS accounts",
			fragment:  serverErrorMsg,
		}),
		Entry("aws get 404", apiErrorCase{
			args:      []string{"registration", "aws", "get", "--ids", "1"},
			routes:    []route{{method: http.MethodGet, prefix: awsEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "get AWS accounts",
			fragment:  notFoundMsg,
		}),
		Entry("aws create 404", apiErrorCase{
			args:      []string{"registration", "aws", "create", "--account-id", "1"},
			routes:    []route{{method: http.MethodPost, prefix: awsEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "create AWS account registration",
			fragment:  notFoundMsg,
		}),
		Entry("aws update 404", apiErrorCase{
			args:      []string{"registration", "aws", "update", "--account-id", "1"},
			routes:    []route{{method: http.MethodPatch, prefix: awsEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "update AWS account registration",
			fragment:  notFoundMsg,
		}),
		Entry("aws delete 503", apiErrorCase{
			args:      []string{"registration", "aws", "delete", "--ids", "1"},
			routes:    []route{{method: http.MethodDelete, prefix: awsEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "delete AWS account registration",
			fragment:  serverErrorMsg,
		}),
		Entry("azure list 503", apiErrorCase{
			args:      []string{"registration", "azure", "list"},
			routes:    []route{{method: http.MethodGet, prefix: azureListPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "list Azure registrations",
			fragment:  serverErrorMsg,
		}),
		Entry("azure create 404", apiErrorCase{
			args:      []string{"registration", "azure", "create", "--tenant-id", "t"},
			routes:    []route{{method: http.MethodPost, prefix: azureEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "create Azure registration",
			fragment:  notFoundMsg,
		}),
		Entry("azure delete 503", apiErrorCase{
			args:      []string{"registration", "azure", "delete", "--tenant-ids", "t"},
			routes:    []route{{method: http.MethodDelete, prefix: azureEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "delete Azure registration",
			fragment:  serverErrorMsg,
		}),
		Entry("gcp list 503", apiErrorCase{
			args:      []string{"registration", "gcp", "list"},
			routes:    []route{{method: http.MethodGet, prefix: gcpListPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "list GCP registrations",
			fragment:  serverErrorMsg,
		}),
		Entry("gcp create 404", apiErrorCase{
			args:      []string{"registration", "gcp", "create", "--entity-id", "1", "--infra-project-id", "p"},
			routes:    []route{{method: http.MethodPost, prefix: gcpEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "create GCP registration",
			fragment:  notFoundMsg,
		}),
		Entry("gcp delete 503", apiErrorCase{
			args:      []string{"registration", "gcp", "delete", "--ids", "1"},
			routes:    []route{{method: http.MethodDelete, prefix: gcpEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "delete GCP registration",
			fragment:  serverErrorMsg,
		}),
		Entry("oci list 404", apiErrorCase{
			args:      []string{"registration", "oci", "list"},
			routes:    []route{{method: http.MethodGet, prefix: ociListPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "list OCI registrations",
			fragment:  notFoundMsg,
		}),
		Entry("oci create 503", apiErrorCase{
			args:      []string{"registration", "oci", "create", "--tenancy-ocid", "o", "--home-region", "r", "--user-email", "e"},
			routes:    []route{{method: http.MethodPost, prefix: ociEntitiesPath, fixture: "api_error.json", status: http.StatusServiceUnavailable}},
			operation: "create OCI registration",
			fragment:  serverErrorMsg,
		}),
		Entry("oci delete 404", apiErrorCase{
			args:      []string{"registration", "oci", "delete", "--ids", "1"},
			routes:    []route{{method: http.MethodDelete, prefix: ociEntitiesPath, fixture: "api_error.json", status: http.StatusNotFound}},
			operation: "delete OCI registration",
			fragment:  notFoundMsg,
		}),
	)
})
