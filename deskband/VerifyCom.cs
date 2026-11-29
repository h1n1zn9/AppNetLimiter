using System;
using System.Runtime.InteropServices;
using AppNetLimiterDeskBand;

public class VerifyCom {
    public static int Main() {
        Guid clsid = new Guid("9A4E8C62-5D31-4B8F-9E27-C1804F62B9D1");
        Type comType = Type.GetTypeFromCLSID(clsid, true);
        object instance = Activator.CreateInstance(comType);
        IDeskBand2 band = (IDeskBand2)instance;
        DESKBANDINFO dbi = new DESKBANDINFO();
        dbi.dwMask = 0x0001 | 0x0008 | 0x0010 | 0x0020;
        int hr = band.GetBandInfo(1, 0, ref dbi);
        bool comp;
        int hr2 = band.CanRenderComposited(out comp);
        IntPtr hwnd;
        int hr3 = band.GetWindow(out hwnd);
        band.CloseDW(0);
        Console.WriteLine("COM_VERIFY_OK hr=" + hr + " minX=" + dbi.ptMinSize.x + " comp=" + comp + " hwnd=" + hwnd);
        return (hr == 0 && hr2 == 0 && hr3 == 0 && hwnd != IntPtr.Zero) ? 0 : 1;
    }
}