using System.Runtime.InteropServices;

namespace TestDLLNative
{
    public static class NativeExports
    {
        /* [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(nint hWnd, string lpText, string lpCaption, uint uType);

        const uint MB_ICONINFORMATION = 0x00000040;

        [UnmanagedCallersOnly(EntryPoint = "ShowMessage")]
        public static int ShowMessage()
        {
            MessageBoxW(0, "Exported function called from manually mapped DLL!", "TestDLLNative::ShowMessage", MB_ICONINFORMATION);
            return 42;
        }*/

        /*
        [ModuleInitializer]
        public static void Init()
        {
            Console.WriteLine("Hello from NativeAOT DLL");
        }

 

        [UnmanagedCallersOnly(EntryPoint = "Add")]
        public static int Add(int a, int b)
        {
            return a + b;
        }*/

        [UnmanagedCallersOnly(EntryPoint = "DllMain")]
        public static bool DllMain(IntPtr hModule, uint ul_reason_for_call, IntPtr lpReserved)
        {
            switch (ul_reason_for_call)
            {
                case 1:
                    Console.WriteLine("Hello from NativeAOT DLL");
                    break;
                default:
                    break;
            }
            return true;
        }
    }
}
