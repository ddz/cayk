// The kernel's record of a running process's code signature. libsystem_kernel exports these two
// calls, and XNU's bsd/sys/codesign.h and osfmk/kern/cs_blobs.h declare them with the values
// below, but the macOS SDK ships neither header.

#ifndef CAYK_CODESIGNING_H
#define CAYK_CODESIGNING_H

#include <mach/message.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
// As csops, for the exact process `token` names. It fails once that process has exited or
// replaced itself, where a bare pid could by then name another process.
int csops_audittoken(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, audit_token_t *token);

// Operations.
enum {
    CAYK_CS_OPS_STATUS = 0,               // uint32_t of the flags below
    CAYK_CS_OPS_IDENTITY = 11,            // 8-byte header, then the signing identifier
    CAYK_CS_OPS_TEAMID = 14,              // 8-byte header, then the team identifier
    CAYK_CS_OPS_VALIDATION_CATEGORY = 17, // uint32_t of the categories below
};

// Status flags.
enum {
    CAYK_CS_VALID = 0x00000001,           // the signature still covers what is running
    CAYK_CS_PLATFORM_BINARY = 0x04000000, // part of the operating system
};

// Who the system found behind the signature when it let the program run.
enum {
    CAYK_CS_VALIDATION_CATEGORY_INVALID = 0,
    CAYK_CS_VALIDATION_CATEGORY_PLATFORM = 1,
    CAYK_CS_VALIDATION_CATEGORY_TESTFLIGHT = 2,
    CAYK_CS_VALIDATION_CATEGORY_DEVELOPMENT = 3,
    CAYK_CS_VALIDATION_CATEGORY_APP_STORE = 4,
    CAYK_CS_VALIDATION_CATEGORY_ENTERPRISE = 5,
    CAYK_CS_VALIDATION_CATEGORY_DEVELOPER_ID = 6,
    CAYK_CS_VALIDATION_CATEGORY_LOCAL_SIGNING = 7,
    CAYK_CS_VALIDATION_CATEGORY_ROSETTA = 8,
    CAYK_CS_VALIDATION_CATEGORY_OOPJIT = 9,
    CAYK_CS_VALIDATION_CATEGORY_NONE = 10,
};

#endif
