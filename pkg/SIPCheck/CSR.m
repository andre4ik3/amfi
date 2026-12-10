#import <Foundation/Foundation.h>

extern int csr_get_active_config(uint32_t *config);
static const uint32_t CSR_ALLOW_TASK_FOR_PID = 1u << 2;

BOOL CSRTaskForPidAllowed() {
  uint32_t config = 0;
  csr_get_active_config(&config);
  return (config & CSR_ALLOW_TASK_FOR_PID) != 0;
}
