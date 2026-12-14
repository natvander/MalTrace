/* MalTrace TESTCASE toolkit: a benign console program with code shapes that are useful for Ghidra and Compare tests.
 * It never contacts a network, never changes system settings and only writes inside %TEMP%\maltrace-testcase.
 * Build variants: -DTC_VARIANT=2 changes constants and one routine so two builds are similar but not identical. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef TC_VARIANT
#define TC_VARIANT 1
#endif
#if TC_VARIANT == 2
#define TC_KEY 0x5Au
#define TC_ROUNDS 5
#else
#define TC_KEY 0x3Cu
#define TC_ROUNDS 3
#endif

static const char tc_marker[] = "MALTRACE-TESTCASE-MARKER benign fixture";   /* for the YARA rule in rules/ */

/* ---- Checksums ---------------------------------------------------------------------------------------------- */
static uint32_t crc_table[256];
static void crc32_init(void){
  for(uint32_t i=0;i<256;i++){uint32_t c=i;for(int k=0;k<8;k++)c=c&1?0xEDB88320u^(c>>1):c>>1;crc_table[i]=c;}
}
static uint32_t crc32_calc(const uint8_t *p,size_t n){
  uint32_t c=0xFFFFFFFFu;while(n--)c=crc_table[(c^*p++)&0xFF]^(c>>8);return c^0xFFFFFFFFu;
}
static uint32_t adler32_calc(const uint8_t *p,size_t n){
  uint32_t a=1,b=0;for(size_t i=0;i<n;i++){a=(a+p[i])%65521u;b=(b+a)%65521u;}return (b<<16)|a;
}

/* ---- Encoded strings: a typical XOR decode loop (benign text only) ----------------------------------------- */
static void xor_decode(char *dst,const uint8_t *src,size_t n,uint8_t key){
  for(size_t i=0;i<n;i++)dst[i]=(char)(src[i]^(uint8_t)(key+(uint8_t)i));
  dst[n]=0;
}
static void xor_encode(uint8_t *dst,const char *src,size_t n,uint8_t key){
  for(size_t i=0;i<n;i++)dst[i]=(uint8_t)src[i]^(uint8_t)(key+(uint8_t)i);
}

/* ---- Base64 ------------------------------------------------------------------------------------------------ */
static const char b64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t base64_encode(const uint8_t *in,size_t n,char *out){
  size_t o=0;
  for(size_t i=0;i<n;i+=3){
    uint32_t v=(uint32_t)in[i]<<16|(i+1<n?(uint32_t)in[i+1]<<8:0)|(i+2<n?in[i+2]:0);
    out[o++]=b64[v>>18&63];out[o++]=b64[v>>12&63];
    out[o++]=i+1<n?b64[v>>6&63]:'=';out[o++]=i+2<n?b64[v&63]:'=';
  }
  out[o]=0;return o;
}

/* ---- A tiny bytecode VM: a switch statement Ghidra recovers as a jump table --------------------------------- */
enum {OP_PUSH,OP_ADD,OP_SUB,OP_MUL,OP_DUP,OP_SWAP,OP_JNZ,OP_DEC,OP_PRINT,OP_HALT};
static int64_t vm_run(const int32_t *code,size_t len){
  int64_t st[64];int sp=0;size_t pc=0;int64_t last=0;
  while(pc<len){
    switch(code[pc++]){
      case OP_PUSH: st[sp++]=code[pc++];break;
      case OP_ADD: sp--;st[sp-1]+=st[sp];break;
      case OP_SUB: sp--;st[sp-1]-=st[sp];break;
      case OP_MUL: sp--;st[sp-1]*=st[sp];break;
      case OP_DUP: st[sp]=st[sp-1];sp++;break;
      case OP_SWAP:{int64_t t=st[sp-1];st[sp-1]=st[sp-2];st[sp-2]=t;}break;
      case OP_JNZ:{int32_t to=code[pc++];if(st[sp-1])pc=(size_t)to;}break;
      case OP_DEC: st[sp-1]--;break;
      case OP_PRINT: last=st[sp-1];break;
      case OP_HALT: return last;
      default: return -1;
    }
    if(sp<0||sp>60)return -2;
  }
  return last;
}

/* ---- Data structures: binary search tree with recursion, sorting with a comparator ---------------------------- */
typedef struct node{int key;char name[24];struct node *left,*right;} node;
static node *tree_insert(node *root,int key,const char *name){
  if(!root){node *n=calloc(1,sizeof *n);if(!n)return NULL;n->key=key;strncpy(n->name,name,sizeof n->name-1);return n;}
  if(key<root->key)root->left=tree_insert(root->left,key,name);else root->right=tree_insert(root->right,key,name);
  return root;
}
static int tree_depth(const node *n){if(!n)return 0;int l=tree_depth(n->left),r=tree_depth(n->right);return 1+(l>r?l:r);}
static void tree_walk(const node *n,void(*visit)(const node*,void*),void *ctx){if(!n)return;tree_walk(n->left,visit,ctx);visit(n,ctx);tree_walk(n->right,visit,ctx);}
static void tree_free(node *n){if(!n)return;tree_free(n->left);tree_free(n->right);free(n);}
static void count_visit(const node *n,void *ctx){(void)n;(*(int*)ctx)++;}
static int cmp_desc(const void *a,const void *b){int x=*(const int*)a,y=*(const int*)b;return (y>x)-(y<x);}

/* ---- Small tokenizer state machine ------------------------------------------------------------------------- */
typedef enum {T_START,T_NUMBER,T_WORD,T_SYMBOL} tstate;
static int count_tokens(const char *s,int *numbers,int *words){
  tstate st=T_START;int tokens=0;*numbers=*words=0;
  for(;;s++){
    char c=*s;tstate next=c>='0'&&c<='9'?T_NUMBER:(c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_'?T_WORD:c&&c!=' '?T_SYMBOL:T_START;
    if(next!=st&&next!=T_START){tokens++;if(next==T_NUMBER)(*numbers)++;else if(next==T_WORD)(*words)++;}
    st=next;if(!c)break;
  }
  return tokens;
}

/* ---- Worker threads with a critical section ------------------------------------------------------------------ */
static CRITICAL_SECTION lock;static uint64_t shared_sum;
static DWORD WINAPI worker(LPVOID arg){
  uint64_t local=0;uintptr_t id=(uintptr_t)arg;
  for(uint64_t i=0;i<100000;i++)local+=(i*id)%97u;
  EnterCriticalSection(&lock);shared_sum+=local;LeaveCriticalSection(&lock);return 0;
}

/* ---- Files: only inside %TEMP%\maltrace-testcase, removed again before exit ------------------------------------ */
static int file_roundtrip(const char *text,uint32_t *crc_out){
  char dir[MAX_PATH],path[MAX_PATH];DWORD n=GetTempPathA(MAX_PATH,dir);if(!n||n>MAX_PATH-40)return 0;
  strcat(dir,"maltrace-testcase");CreateDirectoryA(dir,NULL);
  snprintf(path,sizeof path,"%s\\notes-v%d.txt",dir,TC_VARIANT);
  HANDLE h=CreateFileA(path,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);if(h==INVALID_HANDLE_VALUE)return 0;
  DWORD w=0;WriteFile(h,text,(DWORD)strlen(text),&w,NULL);CloseHandle(h);
  h=CreateFileA(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,0,NULL);if(h==INVALID_HANDLE_VALUE)return 0;
  char buf[256]={0};DWORD r=0;ReadFile(h,buf,sizeof buf-1,&r,NULL);CloseHandle(h);
  *crc_out=crc32_calc((const uint8_t*)buf,r);
  DeleteFileA(path);RemoveDirectoryA(dir);return (int)r;
}
/* Registry: read-only query of a standard value; nothing is written. */
static void read_product_name(char *out,DWORD size){
  HKEY k;out[0]=0;
  if(RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",0,KEY_QUERY_VALUE,&k)==ERROR_SUCCESS){
    DWORD type=0;if(RegQueryValueExA(k,"ProductName",NULL,&type,(LPBYTE)out,&size)!=ERROR_SUCCESS||type!=REG_SZ)out[0]=0;RegCloseKey(k);
  }
  if(!out[0])strcpy(out,"unknown");
}

int main(int argc,char **argv){
  (void)argv;crc32_init();InitializeCriticalSection(&lock);
  printf("MalTrace TESTCASE toolkit v%d (benign)\n",TC_VARIANT);
  /* checksums */
  const char *sample="The quick brown fox jumps over the lazy dog";
  printf("crc32=%08lx adler32=%08lx\n",(unsigned long)crc32_calc((const uint8_t*)sample,strlen(sample)),(unsigned long)adler32_calc((const uint8_t*)sample,strlen(sample)));
  /* encoded string */
  const char *plain="hello from a benign test case";uint8_t enc[64];char dec[64];size_t len=strlen(plain);
  xor_encode(enc,plain,len,TC_KEY);xor_decode(dec,enc,len,TC_KEY);
  char b[128];base64_encode(enc,len,b);printf("xor+base64=%s decoded=\"%s\"\n",b,dec);
  /* VM: factorial of TC_ROUNDS+2 */
  int32_t prog[]={OP_PUSH,1,OP_PUSH,TC_ROUNDS+2, OP_DUP,OP_PUSH,0,OP_SWAP,OP_SUB,OP_HALT};
  int32_t fact[]={OP_PUSH,1,OP_PUSH,TC_ROUNDS+2,/*4:*/OP_SWAP,OP_PUSH,0,OP_ADD,OP_SWAP,OP_DUP,OP_PUSH,0,OP_ADD,OP_SWAP,OP_DEC,OP_SWAP,OP_PRINT,OP_HALT};
  printf("vm=%lld vm2=%lld\n",(long long)vm_run(prog,sizeof prog/sizeof *prog),(long long)vm_run(fact,sizeof fact/sizeof *fact));
  /* tree and sort */
  node *root=NULL;const char *names[]={"alpha","bravo","charlie","delta","echo","foxtrot","golf","hotel"};
  int keys[]={50,30,70,20,40,60,80,35};for(int i=0;i<8;i++)root=tree_insert(root,keys[i]*TC_VARIANT,names[i]);
  int visited=0;tree_walk(root,count_visit,&visited);printf("tree nodes=%d depth=%d\n",visited,tree_depth(root));tree_free(root);
  qsort(keys,8,sizeof *keys,cmp_desc);printf("sorted first=%d last=%d\n",keys[0],keys[7]);
  /* tokenizer */
  int nums=0,words=0;int t=count_tokens("load r1, 42 ; add r1, r2 + 7",&nums,&words);printf("tokens=%d numbers=%d words=%d\n",t,nums,words);
  /* threads */
  HANDLE th[4];for(uintptr_t i=0;i<4;i++)th[i]=CreateThread(NULL,0,worker,(LPVOID)(i+1),0,NULL);
  WaitForMultipleObjects(4,th,TRUE,INFINITE);for(int i=0;i<4;i++)CloseHandle(th[i]);printf("threads sum=%llu\n",(unsigned long long)shared_sum);
  /* files and registry */
  uint32_t fcrc=0;int bytes=file_roundtrip(tc_marker,&fcrc);printf("temp file bytes=%d crc=%08lx (deleted)\n",bytes,(unsigned long)fcrc);
  char product[128];read_product_name(product,sizeof product);SYSTEM_INFO si;GetNativeSystemInfo(&si);
  printf("system=%s cpus=%lu\n",product,(unsigned long)si.dwNumberOfProcessors);
  DeleteCriticalSection(&lock);
  return argc>99;
}
