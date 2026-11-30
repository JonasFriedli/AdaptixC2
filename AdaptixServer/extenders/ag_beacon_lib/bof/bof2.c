__declspec(dllimport) void BeaconPrintf(int type, const char* fmt, ...);
void go(char* buffer, int length) {
	BeaconPrintf(0, "%d|%d", 7, 7);
}
