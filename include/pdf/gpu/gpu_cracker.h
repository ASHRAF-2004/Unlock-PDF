#ifndef UNLOCK_PDF_PDF_GPU_GPU_CRACKER_H
#define UNLOCK_PDF_PDF_GPU_GPU_CRACKER_H

#include <string>
#include <vector>

#include "pdf/pdf_cracker.h"
#include "pdf/pdf_types.h"
#include "util/wordlist_generator.h"

namespace unlock_pdf::pdf::gpu {

struct GpuDevice {
    int platform_index = 0;
    int device_index = 0;
    std::string name;
    unsigned compute_units = 0;
    unsigned long long global_mem = 0;
};

// True if OpenCL.dll loads and exposes the needed entry points.
bool opencl_runtime_available();

// All OpenCL GPU devices, flattened across platforms (ordinal = position here).
std::vector<GpuDevice> list_devices();

// GPU verification is implemented for the standard security handler,
// password-based, revisions 2/3/4 (RC4-40/128 and AES-128). Others -> CPU.
bool is_supported(const PDFEncryptInfo& info);

// Unified GPU / CPU+GPU cracker.
//   wordlist_path empty  -> brute force using brute_opts
//   use_cpu true         -> also run CPU worker threads over disjoint candidates
// Returns false only on setup failure (caller may fall back to the CPU engine).
bool crack(const std::string& pdf_path,
           const unlock_pdf::util::WordlistOptions& brute_opts,
           const std::string& wordlist_path,
           CrackResult& result,
           int device_ordinal,
           bool use_cpu,
           unsigned cpu_threads);

}  // namespace unlock_pdf::pdf::gpu

#endif  // UNLOCK_PDF_PDF_GPU_GPU_CRACKER_H
