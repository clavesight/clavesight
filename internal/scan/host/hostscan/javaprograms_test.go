package hostscan

import (
	"path/filepath"
	"testing"

	"github.com/clavesight/clavesight/internal/data/report/hostreport"
	"github.com/clavesight/clavesight/internal/data/report/javareport"
	"github.com/clavesight/clavesight/internal/scan/host/running"
)

// TestJavaProgramsAreRecorded: running Java programs are named as a person
// would, joined with the Java installation they run on, and the
// installation's IN USE BY names them, not "java".
func TestJavaProgramsAreRecorded(t *testing.T) {
	home := filepath.Join(t.TempDir(), "jvm", "jre-21")
	report := &hostreport.Report{Java: []javareport.Installation{{Path: home, Version: "21.0.1"}}}
	java := filepath.Join(home, "bin", "java")
	result := running.Result{Processes: []running.Process{
		{Program: java, Files: []string{java}, JavaName: "Apache Kafka", JavaNameFrom: running.NameFromManifest, JavaPath: "/opt/kafka/kafka.jar", Ports: []int{9092}},
		{Program: java, Files: []string{java}, JavaName: "Apache Kafka", JavaNameFrom: running.NameFromManifest, JavaPath: "/opt/kafka/kafka.jar", Ports: []int{9093, 9092}},
		{Program: "/usr/bin/java", Files: []string{"/usr/bin/java"}, JavaName: "payroll", JavaNameFrom: running.NameFromFile},
		{Program: "/usr/sbin/nginx", Files: []string{"/usr/sbin/nginx"}},
	}}
	recordUse(report, watchedFiles(report), result)
	markStarted(report, &result)

	got := report.Running.JavaPrograms
	if len(got) != 2 {
		t.Fatalf("java programs: %+v", got)
	}
	kafka := got[0]
	if kafka.Name != "Apache Kafka" || kafka.Processes != 2 || kafka.Installation != home ||
		len(kafka.Ports) != 2 || kafka.Ports[0] != 9092 || kafka.Ports[1] != 9093 {
		t.Errorf("the two processes of Kafka: %+v", kafka)
	}
	if got[1].Name != "payroll" || got[1].Installation != "" {
		t.Errorf("a program on no known Java: %+v", got[1])
	}
	for _, use := range report.ReadinessFacts.Files {
		if use.Path == home {
			if len(use.Programs) != 1 || use.Programs[0] != "Apache Kafka" {
				t.Errorf("the Java installation is used by %v", use.Programs)
			}
			return
		}
	}
	t.Errorf("the Java installation has no use: %+v", report.ReadinessFacts.Files)
}
