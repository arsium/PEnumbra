
namespace TestExeNative
{
    internal class Program
    {
   /*     [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int MessageBoxW(nint hWnd, string lpText, string lpCaption, uint uType);

        const uint MB_ICONINFORMATION = 0x00000040;*/

        static int Main()
        {
            //MessageBoxW(0, "Hello from manually loaded NativeAOT EXE!", "TestExeNative", MB_ICONINFORMATION);
            Console.WriteLine("Hello from NativeAOT EXE");
            return 0;
        }
    }
}
