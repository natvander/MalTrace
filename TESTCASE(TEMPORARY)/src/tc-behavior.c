/* MalTrace TESTCASE behavior program: a benign console program that performs a fixed list of actions which
 * sandboxes commonly map to MITRE ATT&CK techniques, then undoes every change it made.
 * Purpose: upload this same harmless file to several sandboxes (CAPE, ANY.RUN, Triage, Hybrid Analysis, ...) and
 * compare each sandbox report with groundtruth/tc-behavior.groundtruth.json, which lists these actions by design.
 *
 *   T1140      decodes a Base64 string and an XOR string in memory
 *   T1082      reads the processor count, page size and physical memory size
 *   T1012      reads HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductName
 *   T1057      lists running processes (prints only the count)
 *   T1083      lists the entries of %TEMP% (prints only the count)
 *   T1070.004  creates %TEMP%\maltrace-behavior\probe.txt, then deletes the file and the folder
 *   T1059.003  runs cmd.exe /c echo maltrace-testcase
 *   T1547.001  writes HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MalTraceTestcase = "cmd.exe /c exit 0",
 *              waits 2 seconds so a sandbox can record it, then deletes the value
 *   T1071.004  sends one DNS query for maltrace-test.invalid (a reserved name that never resolves)
 *
 * No other network traffic, nothing installed, nothing left behind. Every step prints its result. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <windns.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const char tc_marker[] = "MALTRACE-TESTCASE-MARKER behavior fixture";   /* for the YARA rule in rules/ */
static const char run_key[] = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const char run_value[] = "MalTraceTestcase";
static int failures = 0;

static void report(const char *technique, const char *what, int ok, const char *detail){
  printf("%-9s %-40s %s  %s\n", technique, what, ok ? "ok  " : "FAIL", detail);
  if(!ok) failures++;
}

/* ---- T1140: decode strings at run time ---------------------------------------------------------------------- */
static int b64_value(char c){
  if(c >= 'A' && c <= 'Z') return c - 'A';
  if(c >= 'a' && c <= 'z') return c - 'a' + 26;
  if(c >= '0' && c <= '9') return c - '0' + 52;
  if(c == '+') return 62;
  if(c == '/') return 63;
  return -1;
}
static size_t b64_decode(const char *in, char *out, size_t cap){
  size_t n = 0; uint32_t acc = 0; int bits = 0;
  for(; *in && *in != '='; in++){
    int v = b64_value(*in); if(v < 0) return 0;
    acc = (acc << 6) | (uint32_t)v; bits += 6;
    if(bits >= 8){ bits -= 8; if(n + 1 >= cap) return 0; out[n++] = (char)((acc >> bits) & 0xFF); }
  }
  out[n] = 0; return n;
}
static void xor_decode(char *dst, const uint8_t *src, size_t n, uint8_t key){
  for(size_t i = 0; i < n; i++) dst[i] = (char)(src[i] ^ (uint8_t)(key + (uint8_t)i));
  dst[n] = 0;
}
static void step_decode(void){
  char a[64], b[64], detail[160];
  static const uint8_t enc[] = {0x4F,0x5C,0x50,0x5B,0x22,0x2E,0x3A,0x6E,0x27,0x2A,0x2B,0x37,0x29,0x3B,0x23,0x38,0x23,0x23};
  size_t n = b64_decode("bWFsdHJhY2UtdGVzdGNhc2U=", a, sizeof a);
  xor_decode(b, enc, sizeof enc, 0x3C);
  snprintf(detail, sizeof detail, "base64 -> \"%s\", xor -> \"%s\"", a, b);
  report("T1140", "decode Base64 and XOR strings", n > 0 && strcmp(a, "maltrace-testcase") == 0 && strcmp(b, "sandbox-comparison") == 0, detail);
}

/* ---- T1082: system information ------------------------------------------------------------------------------ */
static void step_system_info(void){
  SYSTEM_INFO si; MEMORYSTATUSEX ms; char detail[160];
  GetNativeSystemInfo(&si);
  ms.dwLength = sizeof ms;
  BOOL ok = GlobalMemoryStatusEx(&ms);
  snprintf(detail, sizeof detail, "%lu processors, page %lu bytes, %llu MiB memory",
           (unsigned long)si.dwNumberOfProcessors, (unsigned long)si.dwPageSize, ok ? (unsigned long long)(ms.ullTotalPhys >> 20) : 0ULL);
  report("T1082", "read system information", ok, detail);
}

/* ---- T1012: query registry ---------------------------------------------------------------------------------- */
static void step_query_registry(void){
  char product[128] = {0}, detail[200]; DWORD size = sizeof product;
  LSTATUS st = RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName",
                            RRF_RT_REG_SZ, NULL, product, &size);
  if(st == ERROR_SUCCESS) snprintf(detail, sizeof detail, "ProductName = %s", product);
  else snprintf(detail, sizeof detail, "error %ld", (long)st);
  report("T1012", "read Windows ProductName from registry", st == ERROR_SUCCESS, detail);
}

/* ---- T1057: process discovery ------------------------------------------------------------------------------- */
static void step_process_discovery(void){
  char detail[80]; int count = 0;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if(snap != INVALID_HANDLE_VALUE){
    PROCESSENTRY32 pe; pe.dwSize = sizeof pe;
    if(Process32First(snap, &pe)) do count++; while(Process32Next(snap, &pe));
    CloseHandle(snap);
  }
  snprintf(detail, sizeof detail, "%d processes", count);
  report("T1057", "list running processes", count > 0, detail);
}

/* ---- T1083: file and directory discovery -------------------------------------------------------------------- */
static void step_file_discovery(const char *tmp){
  char pattern[MAX_PATH + 4], detail[80]; int count = 0; WIN32_FIND_DATAA fd;
  snprintf(pattern, sizeof pattern, "%s*", tmp);
  HANDLE h = FindFirstFileA(pattern, &fd);
  if(h != INVALID_HANDLE_VALUE){ do count++; while(FindNextFileA(h, &fd)); FindClose(h); }
  snprintf(detail, sizeof detail, "%d entries in %%TEMP%%", count);
  report("T1083", "list the %TEMP% folder", h != INVALID_HANDLE_VALUE, detail);
}

/* ---- T1070.004: create, then delete a file ------------------------------------------------------------------ */
static void step_file_deletion(const char *tmp){
  char dir[MAX_PATH + 32], file[MAX_PATH + 48]; DWORD written = 0;
  snprintf(dir, sizeof dir, "%smaltrace-behavior", tmp);
  snprintf(file, sizeof file, "%s\\probe.txt", dir);
  CreateDirectoryA(dir, NULL);
  HANDLE h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  BOOL wrote = h != INVALID_HANDLE_VALUE && WriteFile(h, tc_marker, (DWORD)strlen(tc_marker), &written, NULL);
  if(h != INVALID_HANDLE_VALUE) CloseHandle(h);
  BOOL removed = DeleteFileA(file) && RemoveDirectoryA(dir);
  report("T1070.004", "create and delete %TEMP%\\maltrace-behavior", wrote && removed,
         removed ? "file and folder removed" : "could not remove the probe file or folder");
}

/* ---- T1059.003: Windows command shell ----------------------------------------------------------------------- */
static void step_command_shell(const char *sysdir){
  char cmd[MAX_PATH + 64], detail[80]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD code = 1;
  snprintf(cmd, sizeof cmd, "\"%s\\cmd.exe\" /c echo maltrace-testcase", sysdir);
  memset(&si, 0, sizeof si); si.cb = sizeof si; memset(&pi, 0, sizeof pi);
  BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
  if(ok){
    WaitForSingleObject(pi.hProcess, 10000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
  }
  if(ok) snprintf(detail, sizeof detail, "cmd.exe exit code %lu", (unsigned long)code);
  else snprintf(detail, sizeof detail, "CreateProcess failed (error %lu)", (unsigned long)GetLastError());
  report("T1059.003", "run cmd.exe /c echo maltrace-testcase", ok && code == 0, detail);
}

/* ---- T1547.001: Run key, written and removed ---------------------------------------------------------------- */
static void step_run_key(const char *sysdir){
  char data[MAX_PATH + 32]; HKEY key; LSTATUS st;
  snprintf(data, sizeof data, "\"%s\\cmd.exe\" /c exit 0", sysdir);
  st = RegCreateKeyExA(HKEY_CURRENT_USER, run_key, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL);
  if(st != ERROR_SUCCESS){ report("T1547.001", "write and remove HKCU Run value", 0, "cannot open the Run key"); return; }
  LSTATUS set = RegSetValueExA(key, run_value, 0, REG_SZ, (const BYTE *)data, (DWORD)strlen(data) + 1);
  Sleep(2000);
  LSTATUS del = RegDeleteValueA(key, run_value);
  RegCloseKey(key);
  report("T1547.001", "write and remove HKCU Run value", set == ERROR_SUCCESS && del == ERROR_SUCCESS,
         del == ERROR_SUCCESS ? "MalTraceTestcase written, then deleted" : "value could not be deleted: remove it by hand");
}

/* ---- T1071.004: one DNS query for a reserved name ----------------------------------------------------------- */
static void step_dns(void){
  PDNS_RECORD records = NULL; char detail[80];
  DNS_STATUS st = DnsQuery_A("maltrace-test.invalid", DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, &records, NULL);
  if(records) DnsRecordListFree(records, DnsFreeRecordList);
  snprintf(detail, sizeof detail, "status %ld (a failure is expected: .invalid never resolves)", (long)st);
  report("T1071.004", "DNS query maltrace-test.invalid", 1, detail);
}

int main(void){
  char tmp[MAX_PATH + 1], sysdir[MAX_PATH + 1];
  setvbuf(stdout, NULL, _IONBF, 0);   /* keep our lines in order with the child cmd.exe output */
  if(!GetTempPathA(sizeof tmp, tmp) || !GetSystemDirectoryA(sysdir, sizeof sysdir)){ puts("cannot read %TEMP% or the system folder"); return 2; }
  printf("MalTrace TESTCASE behavior program (benign). Every change below is undone before it exits.\n\n");
  step_decode();
  step_system_info();
  step_query_registry();
  step_process_discovery();
  step_file_discovery(tmp);
  step_file_deletion(tmp);
  step_command_shell(sysdir);
  step_run_key(sysdir);
  step_dns();
  printf("\n%s\n", failures ? "Finished with failures (see FAIL above)." : "Finished: all steps ok, nothing left behind.");
  return failures ? 1 : 0;
}
