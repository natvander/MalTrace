/* MalTrace TESTCASE DLL: a few exported functions for the PE exports view and for dynamic loading tests. Benign. */
#include <windows.h>
#include <stdint.h>

__declspec(dllexport) const char *tc_version(void){return "maltrace-testcase-library 1.0 (benign)";}
__declspec(dllexport) uint32_t tc_fnv1a(const char *s){uint32_t h=2166136261u;while(*s){h^=(uint8_t)*s++;h*=16777619u;}return h;}
__declspec(dllexport) int tc_reverse(char *s){int n=0;while(s[n])n++;for(int i=0,j=n-1;i<j;i++,j--){char t=s[i];s[i]=s[j];s[j]=t;}return n;}
__declspec(dllexport) int tc_is_prime(int n){if(n<2)return 0;for(int d=2;d*d<=n;d++)if(n%d==0)return 0;return 1;}
BOOL WINAPI DllMain(HINSTANCE h,DWORD reason,LPVOID r){(void)h;(void)reason;(void)r;return TRUE;}
