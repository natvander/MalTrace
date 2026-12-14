/* MalTrace TESTCASE loader: loads tc-library.dll from its own folder with LoadLibrary/GetProcAddress (dynamic imports
 * that do not appear in the import table) and calls its exports. Benign; it loads only the DLL next to it. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

typedef const char*(*version_fn)(void);typedef uint32_t(*hash_fn)(const char*);typedef int(*prime_fn)(int);
int main(void){
  char path[MAX_PATH];DWORD n=GetModuleFileNameA(NULL,path,MAX_PATH);if(!n||n>=MAX_PATH)return 1;
  char *slash=strrchr(path,'\\');if(!slash)return 1;strcpy(slash+1,"tc-library.dll");
  HMODULE m=LoadLibraryA(path);if(!m){printf("tc-library.dll not found next to the loader\n");return 2;}
  version_fn v=(version_fn)GetProcAddress(m,"tc_version");hash_fn h=(hash_fn)GetProcAddress(m,"tc_fnv1a");prime_fn p=(prime_fn)GetProcAddress(m,"tc_is_prime");
  if(!v||!h||!p){FreeLibrary(m);return 3;}
  int primes=0;for(int i=0;i<200;i++)primes+=p(i);
  printf("%s · fnv1a=%08lx · primes<200=%d\n",v(),(unsigned long)h("maltrace"),primes);
  FreeLibrary(m);return 0;
}
