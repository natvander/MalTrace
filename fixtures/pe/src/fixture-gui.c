/*
 * MalTrace benign GUI fixture: shows two message boxes and exits. Used by tools/record-benign-session.ps1
 * to record a genuine, harmless Windows application session (dialog screenshots and process timing).
 * It imports only user32 MessageBoxW and the C runtime; it does not touch files, the registry or the network.
 */
#include <windows.h>

static int show_step(int step, const wchar_t *text) {
    wchar_t title[64];
    wsprintfW(title, L"MalTrace benign fixture - step %d of 2", step);
    return MessageBoxW(NULL, text, title, MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR command, int show) {
    (void)instance; (void)previous; (void)command; (void)show;
    show_step(1, L"This is a harmless MalTrace test program.\n\nIt only displays this dialog.");
    show_step(2, L"Step 2: the program will exit when this dialog closes.\n\nNo files, registry keys or network connections are used.");
    return 0;
}
