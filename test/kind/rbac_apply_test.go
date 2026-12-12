//go:build kind

package kind

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/restmapper"

	"github.com/sv222/kshield/internal/cli"
)

const (
	rbacApply         = "../../deploy/rbac/kshield-apply.yaml"
	rbacScanNoSecrets = "../../deploy/rbac/kshield-scan-no-secrets.yaml"
	applyRoleName     = "kshield-apply"
	applyPatchesRole  = "kshield-apply-patches"
	noSecretsRoleName = "kshield-scan-no-secrets"
)

func installClusterRoles(t *testing.T, path string, names ...string) {
	t.Helper()
	_, cs := clients(t)
	applyFile(t, path, nil)
	for _, name := range names {
		cleanupDelete(t, "cluster role "+name, func(ctx context.Context) error {
			return cs.RbacV1().ClusterRoles().Delete(ctx, name, metav1.DeleteOptions{})
		})
	}
}

func bindClusterRoles(t *testing.T, ns, sa string, roles ...string) {
	t.Helper()
	_, cs := clients(t)
	newServiceAccount(t, cs, ns, sa)
	for _, role := range roles {
		name := "kshield-t-" + sa + "-" + role
		b := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: ns}},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
		}
		if _, err := cs.RbacV1().ClusterRoleBindings().Create(t.Context(), b, metav1.CreateOptions{FieldManager: fieldManager}); err != nil {
			t.Fatalf("create cluster role binding %s: %v", name, err)
		}
		cleanupDelete(t, "cluster role binding "+name, func(ctx context.Context) error {
			return cs.RbacV1().ClusterRoleBindings().Delete(ctx, name, metav1.DeleteOptions{})
		})
	}
}

func getLive(t *testing.T, gvk schema.GroupVersionKind, ns, name string) (*unstructured.Unstructured, error) {
	t.Helper()
	dyn, cs := clients(t)
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(cs.Discovery()))
	mapping := restMapping(t, mapper, "live", gvk)
	return dyn.Resource(mapping.Resource).Namespace(ns).Get(t.Context(), name, metav1.GetOptions{})
}

func saRemediate(t *testing.T, kc string, args ...string) remediateRun {
	t.Helper()
	full := append([]string{"remediate", "--kubeconfig", kc, "--context", "sa", "--out", filepath.Join(t.TempDir(), "bundle"), "--apply", "--yes"}, args...)
	var stdout, stderr bytes.Buffer
	code := cli.Run(full, strings.NewReader(""), &stdout, &stderr)
	return remediateRun{code, stdout.String(), stderr.String()}
}

func manifestScanFor(t *testing.T, ns string) (scanPath, input string) {
	t.Helper()
	dir := copyDir(t, filepath.Dir(toxicInput), func(name string, data []byte) []byte {
		return []byte(strings.ReplaceAll(string(data), "namespace: "+toxicNS, "namespace: "+ns))
	})
	input = filepath.Join(dir, "input.yaml")
	scanPath = filepath.Join(t.TempDir(), "scan.json")
	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"scan", "manifest", "-f", input, "--format", "json", "--deterministic", "--out", scanPath}, strings.NewReader(""), &stdout, &stderr)
	if code != cli.ExitFindings {
		t.Fatalf("manifest scan exit %d, want %d\nstderr: %s", code, cli.ExitFindings, stderr.String())
	}
	return scanPath, input
}

func TestKindRBACApply(t *testing.T) {
	ns := tempNamespace(t, nil)
	applyToxic(t, ns)
	installPolicyCRDs(t)
	_, cs := clients(t)
	installClusterRoles(t, rbacApply, applyRoleName, applyPatchesRole)
	installClusterRoles(t, rbacScan, scanRoleName)
	installClusterRoles(t, rbacScanNoSecrets, noSecretsRoleName)
	admin := kubeconfig(t)
	policyGVK := schema.GroupVersionKind{Group: "kyverno.io", Version: "v1", Kind: "Policy"}
	scanPath, input := manifestScanFor(t, ns)

	t.Run("a scan role cannot apply", func(t *testing.T) {
		bindClusterRoles(t, ns, "scan-only-apply", scanRoleName)
		waitAllowed(t, cs, ns, "scan-only-apply", "apps", "deployments", "list", ns)
		kc := serviceAccountKubeconfig(t, cs, ns, "scan-only-apply")
		res := saRemediate(t, kc, "--from", scanPath, "-f", input)
		if res.code != cli.ExitApplyFailed {
			t.Fatalf("exit %d, want %d\nstderr: %s\nstdout: %s", res.code, cli.ExitApplyFailed, res.stderr, res.stdout)
		}
		if _, err := getLive(t, policyGVK, ns, "kshield-admission"); !apierrors.IsNotFound(err) {
			t.Errorf("a denied apply left the policy behind: %v", err)
		}
	})

	t.Run("the apply role alone applies the policies of a manifest scan", func(t *testing.T) {
		bindClusterRoles(t, ns, "apply-only", applyRoleName)
		waitAllowed(t, cs, ns, "apply-only", "kyverno.io", "policies", "patch", ns)
		kc := serviceAccountKubeconfig(t, cs, ns, "apply-only")
		dry := saRemediate(t, kc, "--from", scanPath, "-f", input, "--mode", "enforce", "--dry-run")
		if dry.code != 0 || !strings.Contains(dry.stdout, "dry run ok Policy/"+ns+"/kshield-admission") {
			t.Fatalf("dry run exit %d\nstderr: %s\nstdout: %s", dry.code, dry.stderr, dry.stdout)
		}
		res := saRemediate(t, kc, "--from", scanPath, "-f", input, "--mode", "enforce")
		if res.code != 0 {
			t.Fatalf("apply exit %d\nstderr: %s\nstdout: %s", res.code, res.stderr, res.stdout)
		}
		for _, want := range []string{
			"applied CiliumNetworkPolicy/" + ns + "/kshield-egress",
			"applied TracingPolicyNamespaced/" + ns + "/kshield-shell-exec",
			"applied Policy/" + ns + "/kshield-admission",
		} {
			if !strings.Contains(res.stdout, want) {
				t.Errorf("stdout lacks %q:\n%s", want, res.stdout)
			}
		}
		if u := liveObject(t, policyGVK, ns, "kshield-admission"); !managedBy(u, kshieldManager) {
			t.Errorf("Policy kshield-admission is not managed by %s", kshieldManager)
		}
	})

	t.Run("the scan and apply roles apply the policies of a cluster scan", func(t *testing.T) {
		bindClusterRoles(t, ns, "scan-and-apply", scanRoleName, applyRoleName)
		cns := tempNamespace(t, nil)
		applyToxic(t, cns)
		waitAllowed(t, cs, ns, "scan-and-apply", "kyverno.io", "policies", "patch", cns)
		waitAllowed(t, cs, ns, "scan-and-apply", "apps", "deployments", "list", ns)
		kc := serviceAccountKubeconfig(t, cs, ns, "scan-and-apply")
		clusterScan := writeScan(t, admin, cns)
		res := saRemediate(t, kc, "--from", clusterScan)
		if res.code != 0 {
			t.Fatalf("apply exit %d\nstderr: %s\nstdout: %s", res.code, res.stderr, res.stdout)
		}
		if !strings.Contains(res.stdout, "applied Policy/"+cns+"/kshield-admission") {
			t.Errorf("stdout lacks the applied policy:\n%s", res.stdout)
		}
	})

	t.Run("the no-secrets scan role scans the cluster", func(t *testing.T) {
		bindClusterRoles(t, ns, "no-secrets", noSecretsRoleName)
		waitAllowed(t, cs, ns, "no-secrets", "apps", "deployments", "list", ns)
		kc := serviceAccountKubeconfig(t, cs, ns, "no-secrets")
		res := runScan(t, kc, "-n", ns, "--format", "json")
		wantExit(t, res, 1)
		r := decodeReport(t, res)
		if len(r.Errors) > 0 || r.Summary.Incomplete {
			t.Errorf("errors %v, incomplete %v, want none", r.Errors, r.Summary.Incomplete)
		}
	})

	t.Run("the patch role applies the workload patches", func(t *testing.T) {
		pns := tempNamespace(t, nil)
		rootDeploymentWithRunAsNonRootFalse(t, pns)
		bindClusterRoles(t, ns, "patcher", scanRoleName, applyRoleName)
		waitAllowed(t, cs, ns, "patcher", "kyverno.io", "policies", "patch", pns)
		kc := serviceAccountKubeconfig(t, cs, ns, "patcher")
		patchScan := writeScan(t, admin, pns)

		denied := saRemediate(t, kc, "--from", patchScan, "--apply-patches", "--force-conflicts")
		if denied.code != cli.ExitApplyFailed {
			t.Fatalf("apply without the patch role: exit %d, want %d\nstderr: %s\nstdout: %s", denied.code, cli.ExitApplyFailed, denied.stderr, denied.stdout)
		}
		dep, err := cs.AppsV1().Deployments(pns).Get(t.Context(), "vllm", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if sc := dep.Spec.Template.Spec.Containers[0].SecurityContext; sc == nil || sc.RunAsNonRoot == nil || *sc.RunAsNonRoot {
			t.Fatalf("a denied apply changed the Deployment: %+v", sc)
		}

		bindClusterRoles(t, ns, "patcher-2", scanRoleName, applyRoleName, applyPatchesRole)
		waitAllowed(t, cs, ns, "patcher-2", "apps", "deployments", "patch", pns)
		kc2 := serviceAccountKubeconfig(t, cs, ns, "patcher-2")
		res := saRemediate(t, kc2, "--from", patchScan, "--apply-patches", "--force-conflicts")
		if res.code != 0 {
			t.Fatalf("apply with the patch role: exit %d\nstderr: %s\nstdout: %s", res.code, res.stderr, res.stdout)
		}
		dep, err = cs.AppsV1().Deployments(pns).Get(t.Context(), "vllm", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if sc := dep.Spec.Template.Spec.Containers[0].SecurityContext; sc == nil || sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot {
			t.Errorf("the Deployment was not patched: %+v", sc)
		}
	})
}
