package identity

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/pkg"
	syftcpe "github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

const benchmarkPackageCount = 100000

func buildBenchmarkPackages() []pkg.Package {
	names := []string{
		"openssl",
		"OpenSSL",
		"python-requests",
		"curl",
		"",
		"nginx",
		"CaseProduct",
		"case_product",
	}
	packages := make([]pkg.Package, benchmarkPackageCount)
	for index := 0; index < benchmarkPackageCount; index++ {
		name := names[index%len(names)]
		packageValue := pkg.Package{
			ID:      pkg.ID(fmt.Sprintf("bench-%06d", index)),
			Name:    name,
			Version: "1.2.3",
			Type:    syftPkg.DebPkg,
		}
		if name != "" && index%2 == 0 {
			normalized := strings.ToLower(name)
			packageValue.CPEs = []syftcpe.CPE{
				syftcpe.Must(fmt.Sprintf("cpe:2.3:a:%s:%s:1.0.0:*:*:*:*:*:*:*", normalized, normalized), ""),
				syftcpe.Must(fmt.Sprintf("cpe:2.3:a:*:%s:2.*:*:*:*:*:*:*:*", normalized), ""),
			}
		}
		packages[index] = packageValue
	}
	return packages
}

func TestResolve100kPackagesPerformanceGate(t *testing.T) {
	packages := buildBenchmarkPackages()

	start := time.Now()
	table := Resolve(packages)
	elapsed := time.Since(start)

	if table.Stats.PackageCount != benchmarkPackageCount {
		t.Fatalf("package count = %d, want %d", table.Stats.PackageCount, benchmarkPackageCount)
	}
	t.Logf("resolved %d packages into %d rows and %d classes in %s (%.2f ms)",
		table.Stats.PackageCount, table.Stats.RowCount, table.Stats.EquivalenceClassCount,
		elapsed, float64(elapsed.Microseconds())/1000)

	if elapsed > time.Second {
		t.Fatalf("100k-package merge took %s, exceeding the 1s gate", elapsed)
	}
}

func BenchmarkResolve100kPackages(b *testing.B) {
	packages := buildBenchmarkPackages()
	b.ReportAllocs()
	b.ResetTimer()

	for iteration := 0; iteration < b.N; iteration++ {
		table := Resolve(packages)
		if table.Stats.PackageCount != benchmarkPackageCount {
			b.Fatalf("package count = %d", table.Stats.PackageCount)
		}
	}
}
