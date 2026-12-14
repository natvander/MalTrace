/* MalTrace TESTCASE GUI: a benign window that shows a short countdown and closes itself after about 5 seconds.
 * Useful for screenshot, recorded-session and Static analysis tests (window procedure, message loop, timer). */
#define UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

static int remaining=5;
static LRESULT CALLBACK wnd_proc(HWND h,UINT msg,WPARAM w,LPARAM l){
  switch(msg){
    case WM_CREATE: SetTimer(h,1,1000,NULL);return 0;
    case WM_TIMER: if(--remaining<=0){KillTimer(h,1);DestroyWindow(h);}else InvalidateRect(h,NULL,TRUE);return 0;
    case WM_PAINT:{
      PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);wchar_t text[160];
      swprintf(text,160,L"MalTrace TESTCASE GUI (benign)\nThis window closes in %d s.",remaining);
      DrawTextW(dc,text,-1,&r,DT_CENTER|DT_VCENTER|DT_WORDBREAK);EndPaint(h,&ps);return 0;}
    case WM_DESTROY: PostQuitMessage(0);return 0;
  }
  return DefWindowProcW(h,msg,w,l);
}
int WINAPI wWinMain(HINSTANCE inst,HINSTANCE prev,PWSTR cmd,int show){
  (void)prev;(void)cmd;
  WNDCLASSW wc={0};wc.lpfnWndProc=wnd_proc;wc.hInstance=inst;wc.lpszClassName=L"MalTraceTestcase";
  wc.hCursor=LoadCursor(NULL,IDC_ARROW);wc.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);
  if(!RegisterClassW(&wc))return 1;
  HWND h=CreateWindowW(wc.lpszClassName,L"MalTrace TESTCASE",WS_OVERLAPPEDWINDOW&~WS_MAXIMIZEBOX,CW_USEDEFAULT,CW_USEDEFAULT,420,200,NULL,NULL,inst,NULL);
  if(!h)return 1;ShowWindow(h,show);UpdateWindow(h);
  MSG m;while(GetMessageW(&m,NULL,0,0)>0){TranslateMessage(&m);DispatchMessageW(&m);}
  return 0;
}
