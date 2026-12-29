package devopsv1

const (
	Go126OfflineToolchainImageDigest          = "sha256:07558d5472e9acb5fc5656b485e963602e925e00111b8ad676a804306e711ba3"
	Go126OfflineToolchainArchiveConfigDigest  = "sha256:2e6f40580dfa8312d4aab4f49e5ab214d0daa5999ed51be6eb6fe1f246378e4f"
	Go126OfflineToolchainLocalReference       = "matrix.local/matrix-devops/go-1.26-offline-v1:07558d5472e9"
	Go126OfflineToolchainLocalDigestReference = "matrix.local/matrix-devops/go-1.26-offline-v1@" + Go126OfflineToolchainImageDigest

	FixedStepTimeoutSeconds   uint32 = 600
	FixedRunTimeoutSeconds    uint32 = 1_200
	FixedCPUMillis            int64  = 2_000
	FixedMemoryBytes          int64  = 2 * 1024 * 1024 * 1024
	FixedWritableBytes        int64  = 2 * 1024 * 1024 * 1024
	FixedProcessLimit         uint32 = 256
	FixedMaxLogBytes          int64  = 8 * 1024 * 1024
	FixedMaxLogLineBytes      int64  = 16 * 1024
	FixedMaxLogPreviewBytes          = 4096
	FixedLogPreviewSeconds           = 12
	FixedMaxLogChunkBytes     int64  = 64 * 1024
	FixedMaxLogChunksPerBatch        = 1024
	FixedLogPageChunkCount           = 4
	FixedMaxLogPageBytes      int64  = 640 * 1024

	CheckoutTimeoutSeconds            = 120
	MaximumSourceArchiveBytes  int64  = 64 * 1024 * 1024
	MaximumSourceExpandedBytes int64  = 512 * 1024 * 1024
	MaximumSourcePathCount     uint64 = 20_000
)

// FixedVerificationSteps returns a copy so callers cannot mutate the trusted
// catalog shared by another activation.
func FixedVerificationSteps() []VerificationStep {
	return []VerificationStep{
		{Ordinal: 1, Kind: VerificationStepGoTest},
		{Ordinal: 2, Kind: VerificationStepGoVet},
	}
}

// ValidFixedStepResults is shared by the executor receipt and the public
// step summary. The fixed profile stops on the first unsuccessful step.
func ValidFixedStepResults(conclusion, test, vet string) bool {
	switch conclusion {
	case "PASSED":
		return test == "PASSED" && vet == "PASSED"
	case "FAILED", "CANCELLED":
		return (test == conclusion && vet == "NOT_RUN") ||
			(test == "PASSED" && vet == conclusion)
	default:
		return false
	}
}

func FixedVerificationLimits() VerificationLimits {
	return VerificationLimits{
		StepTimeoutSeconds: FixedStepTimeoutSeconds,
		RunTimeoutSeconds:  FixedRunTimeoutSeconds,
		CPUMillis:          FixedCPUMillis,
		MemoryBytes:        FixedMemoryBytes,
		WritableBytes:      FixedWritableBytes,
		ProcessLimit:       FixedProcessLimit,
		MaxLogBytes:        FixedMaxLogBytes,
	}
}
