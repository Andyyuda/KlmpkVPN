package hev.htproxy;

/**
 * JNI binding dari hev-socks5-tunnel (heiher) - MIT license.
 * src/hev-jni.c meregistrasi natives ke class ini tepat saat library
 * dimuat (JNI_OnLoad -> FindClass("hev/htproxy/TProxyService")).
 * PKGNAME/CLSNAME default: hev/htproxy + TProxyService.
 */
public final class TProxyService {
    private TProxyService() {
    }

    static {
        System.loadLibrary("hev-socks5-tunnel");
    }

    public static native boolean TProxyStartService(String config_path, int fd);

    public static native boolean TProxyStopService();

    public static native boolean TProxyIsRunning();

    public static native long[] TProxyGetStats();
}
