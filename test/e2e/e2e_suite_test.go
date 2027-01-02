//go:build e2e

/*
Copyright 2027 Jake Kiernan.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"fmt"
	"os/exec"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/jakekiernan/secret-rotator/test/utils"
)

var (
	managerImage   = "example.com/secret-rotator:e2e"
	reloadAppImage = "example.com/secret-rotator-reloadapp:e2e"
)

func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting secret-rotator e2e suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	By("building the manager image")
	cmd := execMake("docker-build", "IMG="+managerImage)
	_, err := utils.Run(cmd)
	Expect(err).NotTo(HaveOccurred(), "Failed to build the manager image")

	By("loading the manager image into Kind")
	err = utils.LoadImageToKindClusterWithName(managerImage)
	Expect(err).NotTo(HaveOccurred(), "Failed to load the manager image into Kind")

	By("building the restart-only reload app image")
	_, err = utils.Run(exec.Command("docker", "build", "-t", reloadAppImage, "-f", "hack/reloadapp/Dockerfile", "."))
	Expect(err).NotTo(HaveOccurred(), "Failed to build the reload app image")

	By("loading the reload app image into Kind")
	err = utils.LoadImageToKindClusterWithName(reloadAppImage)
	Expect(err).NotTo(HaveOccurred(), "Failed to load the reload app image into Kind")
})
