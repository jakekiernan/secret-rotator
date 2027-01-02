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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/jakekiernan/secret-rotator/test/utils"
)

const (
	operatorNamespace = "secret-rotator-system"
	appNamespace      = "rotation-demo"
)

func execMake(args ...string) *exec.Cmd {
	return exec.Command("make", args...)
}

var _ = Describe("Mock rotation", Ordered, func() {
	BeforeAll(func() {
		By("installing CRDs")
		_, err := utils.Run(execMake("install"))
		Expect(err).NotTo(HaveOccurred())

		By("creating webhook serving certificates")
		_, err = utils.Run(exec.Command("bash", "hack/ensure-webhook-certs.sh"))
		Expect(err).NotTo(HaveOccurred())

		By("deploying the operator")
		_, err = utils.Run(execMake("deploy", "IMG="+managerImage))
		Expect(err).NotTo(HaveOccurred())

		By("injecting the webhook CA bundle")
		_, err = utils.Run(exec.Command("bash", "hack/ensure-webhook-certs.sh", "--patch-ca"))
		Expect(err).NotTo(HaveOccurred())

		By("waiting for the operator to become available")
		_, err = utils.Run(exec.Command("kubectl", "wait", "--for=condition=Available",
			"deployment/secret-rotator-controller-manager",
			"-n", operatorNamespace, "--timeout=3m"))
		Expect(err).NotTo(HaveOccurred())

		By("waiting for the validating webhook to accept requests")
		Eventually(func(g Gomega) {
			manifest := `
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: webhook-ready
  namespace: default
spec:
  targetSecret:
    name: webhook-ready
  provider:
    type: mock
  schedule:
    interval: 24h
  gracePeriod: 2s
  rollout:
    strategy: none
`
			cmd := exec.Command("kubectl", "apply", "--dry-run=server", "-f", "-")
			cmd.Stdin = strings.NewReader(manifest)
			_, err := utils.Run(cmd)
			g.Expect(err).NotTo(HaveOccurred())
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		By("creating the application namespace")
		_, err = utils.Run(exec.Command("kubectl", "create", "ns", appNamespace))
		Expect(err).NotTo(HaveOccurred())
	})

	AfterAll(func() {
		_, _ = utils.Run(exec.Command("kubectl", "delete", "pdb,deploy,svc", "--all", "-n", appNamespace, "--ignore-not-found=true", "--timeout=1m"))
		_, _ = utils.Run(exec.Command("kubectl", "delete", "ns", appNamespace, "--ignore-not-found=true", "--timeout=2m"))
		_, _ = utils.Run(exec.Command("timeout", "2m", "make", "undeploy", "ignore-not-found=true"))
		_, _ = utils.Run(exec.Command("timeout", "2m", "make", "uninstall", "ignore-not-found=true"))
	})

	It("bootstraps a synthetic credential and rotates it without writing secrets to status", func() {
		manifest := `
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: payments-db
  namespace: rotation-demo
spec:
  targetSecret:
    name: payments-db
  provider:
    type: mock
    mock:
      usernamePrefix: payments
  schedule:
    interval: 24h
  gracePeriod: 2s
  rollout:
    strategy: none
  verification:
    type: mock
    timeout: 10s
`
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())

		By("waiting for the initial credential")
		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "secret", "payments-db",
				"-n", appNamespace, "-o", "jsonpath={.data.password}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).NotTo(BeEmpty())
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		first, err := utils.Run(exec.Command("kubectl", "get", "secret", "payments-db",
			"-n", appNamespace, "-o", "jsonpath={.data.password}"))
		Expect(err).NotTo(HaveOccurred())

		By("requesting an immediate rotation")
		_, err = utils.Run(exec.Command("kubectl", "annotate", "rotationpolicy", "payments-db",
			"-n", appNamespace, "secret-rotator.io/rotate-now=true", "--overwrite"))
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			phase, err := utils.Run(exec.Command("kubectl", "get", "rotationpolicy", "payments-db",
				"-n", appNamespace, "-o", "jsonpath={.status.phase}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(phase).To(Equal("Idle"))
			current, err := utils.Run(exec.Command("kubectl", "get", "secret", "payments-db",
				"-n", appNamespace, "-o", "jsonpath={.data.password}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(current).NotTo(Equal(first))
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		status, err := utils.Run(exec.Command("kubectl", "get", "rotationpolicy", "payments-db",
			"-n", appNamespace, "-o", "yaml"))
		Expect(err).NotTo(HaveOccurred())
		Expect(status).NotTo(ContainSubstring(first))

		logs, err := utils.Run(exec.Command("kubectl", "logs",
			"-n", operatorNamespace, "deployment/secret-rotator-controller-manager"))
		Expect(err).NotTo(HaveOccurred())
		Expect(logs).NotTo(ContainSubstring(first))
	})

	It("rejects an unsafe RotationPolicy", func() {
		manifest := `
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: aggressive-cron
  namespace: rotation-demo
spec:
  targetSecret:
    name: aggressive-cron
  provider:
    type: mock
  schedule:
    cron: "* * * * *"
  gracePeriod: 2s
  rollout:
    strategy: none
`
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(cmd)
		Expect(err).To(HaveOccurred())
	})

	It("aborts rotation when the canary rejects the new credential", func() {
		manifest := `
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: canary-db
  namespace: rotation-demo
spec:
  targetSecret:
    name: canary-db
  provider:
    type: mock
    mock:
      usernamePrefix: canary
  schedule:
    interval: 24h
  gracePeriod: 2s
  rollout:
    strategy: none
  canary:
    type: mock
  verification:
    type: mock
    timeout: 10s
`
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "secret", "canary-db",
				"-n", appNamespace, "-o", "jsonpath={.data.password}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).NotTo(BeEmpty())
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		before, err := utils.Run(exec.Command("kubectl", "get", "secret", "canary-db",
			"-n", appNamespace, "-o", "jsonpath={.data.password}"))
		Expect(err).NotTo(HaveOccurred())

		_, err = utils.Run(exec.Command("kubectl", "patch", "rotationpolicy", "canary-db",
			"-n", appNamespace, "--type=merge", "-p",
			`{"spec":{"provider":{"mock":{"failCanary":true}}}}`))
		Expect(err).NotTo(HaveOccurred())
		_, err = utils.Run(exec.Command("kubectl", "annotate", "rotationpolicy", "canary-db",
			"-n", appNamespace, "secret-rotator.io/rotate-now=true", "--overwrite"))
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			lastError, err := utils.Run(exec.Command("kubectl", "get", "rotationpolicy", "canary-db",
				"-n", appNamespace, "-o", "jsonpath={.status.lastError}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(lastError).To(Equal("canary verification failed"))
			current, err := utils.Run(exec.Command("kubectl", "get", "secret", "canary-db",
				"-n", appNamespace, "-o", "jsonpath={.data.password}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(current).To(Equal(before))
		}, 2*time.Minute, 2*time.Second).Should(Succeed())
	})

	It("reloads a restart-only workload with zero failed requests", func() {
		policy := `
apiVersion: rotation.secret-rotator.io/v1alpha1
kind: RotationPolicy
metadata:
  name: reload-db
  namespace: rotation-demo
spec:
  targetSecret:
    name: reload-db
  provider:
    type: mock
    mock:
      usernamePrefix: reload
  schedule:
    interval: 24h
  gracePeriod: 10s
  rollout:
    strategy: none
  canary:
    type: mock
  verification:
    type: mock
    timeout: 10s
`
		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(policy)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			out, err := utils.Run(exec.Command("kubectl", "get", "secret", "reload-db",
				"-n", appNamespace, "-o", "jsonpath={.data.password}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).NotTo(BeEmpty())
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		first, err := utils.Run(exec.Command("kubectl", "get", "secret", "reload-db",
			"-n", appNamespace, "-o", "jsonpath={.data.password}"))
		Expect(err).NotTo(HaveOccurred())

		workload := fmt.Sprintf(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: reload-app
  namespace: rotation-demo
  annotations:
    secret-rotator.io/reload: "true"
spec:
  replicas: 2
  selector:
    matchLabels:
      app: reload-app
  strategy:
    rollingUpdate:
      maxUnavailable: 0
      maxSurge: 1
  template:
    metadata:
      labels:
        app: reload-app
    spec:
      terminationGracePeriodSeconds: 10
      containers:
        - name: app
          image: %s
          imagePullPolicy: IfNotPresent
          ports:
            - containerPort: 8080
          env:
            - name: PASSWORD
              valueFrom:
                secretKeyRef:
                  name: reload-db
                  key: password
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
            periodSeconds: 1
---
apiVersion: v1
kind: Service
metadata:
  name: reload-app
  namespace: rotation-demo
spec:
  selector:
    app: reload-app
  ports:
    - port: 8080
      targetPort: 8080
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: reload-app
  namespace: rotation-demo
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: reload-app
`, reloadAppImage)
		cmd = exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(workload)
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())

		_, err = utils.Run(exec.Command("kubectl", "rollout", "status", "deployment/reload-app",
			"-n", appNamespace, "--timeout=3m"))
		Expect(err).NotTo(HaveOccurred())

		_, err = utils.Run(exec.Command("kubectl", "patch", "rotationpolicy", "reload-db",
			"-n", appNamespace, "--type=merge", "-p",
			`{"spec":{"rollout":{"strategy":"none","workloadRef":{"kind":"Deployment","name":"reload-app"},"timeout":"2m"}}}`))
		Expect(err).NotTo(HaveOccurred())

		probe := fmt.Sprintf(`
apiVersion: apps/v1
kind: Deployment
metadata:
  name: reload-probe
  namespace: rotation-demo
spec:
  replicas: 1
  selector:
    matchLabels:
      app: reload-probe
  template:
    metadata:
      labels:
        app: reload-probe
    spec:
      containers:
        - name: probe
          image: %s
          imagePullPolicy: IfNotPresent
          env:
            - name: PROBE_URL
              value: http://reload-app.rotation-demo.svc:8080/healthz
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
            periodSeconds: 1
---
apiVersion: v1
kind: Service
metadata:
  name: reload-probe
  namespace: rotation-demo
spec:
  selector:
    app: reload-probe
  ports:
    - port: 8080
      targetPort: 8080
`, reloadAppImage)
		cmd = exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(probe)
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
		_, err = utils.Run(exec.Command("kubectl", "rollout", "status", "deployment/reload-probe",
			"-n", appNamespace, "--timeout=2m"))
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			_, err := utils.Run(exec.Command("kubectl", "get", "--raw",
				"/api/v1/namespaces/rotation-demo/services/reload-probe:8080/proxy/ready"))
			g.Expect(err).NotTo(HaveOccurred())
		}, 30*time.Second, 200*time.Millisecond).Should(Succeed())
		_, err = utils.Run(exec.Command("kubectl", "get", "--raw",
			"/api/v1/namespaces/rotation-demo/services/reload-probe:8080/proxy/reset"))
		Expect(err).NotTo(HaveOccurred())

		_, err = utils.Run(exec.Command("kubectl", "annotate", "rotationpolicy", "reload-db",
			"-n", appNamespace, "secret-rotator.io/rotate-now=true", "--overwrite"))
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			phase, err := utils.Run(exec.Command("kubectl", "get", "rotationpolicy", "reload-db",
				"-n", appNamespace, "-o", "jsonpath={.status.phase}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(phase).To(Equal("Idle"))
			current, err := utils.Run(exec.Command("kubectl", "get", "secret", "reload-db",
				"-n", appNamespace, "-o", "jsonpath={.data.password}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(current).NotTo(Equal(first))
			stamp, err := utils.Run(exec.Command("kubectl", "get", "deployment", "reload-app",
				"-n", appNamespace, "-o", "jsonpath={.spec.template.metadata.annotations.secret-rotator\\.io/restarted-at}"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(stamp).NotTo(BeEmpty())
		}, 3*time.Minute, 2*time.Second).Should(Succeed())

		_, err = utils.Run(exec.Command("kubectl", "rollout", "status", "deployment/reload-app",
			"-n", appNamespace, "--timeout=2m"))
		Expect(err).NotTo(HaveOccurred())

		failures, err := utils.Run(exec.Command("kubectl", "get", "--raw",
			"/api/v1/namespaces/rotation-demo/services/reload-probe:8080/proxy/failures"))
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.TrimSpace(failures)).To(Equal("0"), "reload probe failures=%s", failures)
	})
})
