using System.Runtime.InteropServices;

namespace TestPEnumbra
{
    internal class Program
    {
        [DllImport("ntdll.dll")]
        static extern int NtAllocateVirtualMemory(
            nint ProcessHandle,
            ref nint BaseAddress,
            nuint ZeroBits,
            ref nuint RegionSize,
            uint AllocationType,
            uint Protect);

        const uint MEM_COMMIT = 0x1000;
        const uint MEM_RESERVE = 0x2000;
        const uint PAGE_EXECUTE_READWRITE = 0x40;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate nuint LoaderEntry(nint pPEData, uint flags, nint moduleName);

        static void Main(string[] args)
        {
            string path = "penumbra.exe";
            if (args.Length > 0)
                path = args[0];

            if (!File.Exists(path))
            {
                Console.WriteLine($"File not found: {path}");
                return;
            }

            byte[] peData = File.ReadAllBytes(path);
            Console.WriteLine($"Read {peData.Length} bytes from {path}");

            // Parse PE headers from raw file
            int e_lfanew = BitConverter.ToInt32(peData, 0x3C);
            int numSections = BitConverter.ToInt16(peData, e_lfanew + 0x06);
            int sizeOfOptionalHeader = BitConverter.ToInt16(peData, e_lfanew + 0x14);
            int entryPointRva = BitConverter.ToInt32(peData, e_lfanew + 0x28);
            int sizeOfImage = BitConverter.ToInt32(peData, e_lfanew + 0x50);
            int sizeOfHeaders = BitConverter.ToInt32(peData, e_lfanew + 0x54);

            Console.WriteLine($"SizeOfImage:    0x{sizeOfImage:X}");
            Console.WriteLine($"SizeOfHeaders:  0x{sizeOfHeaders:X}");
            Console.WriteLine($"Sections:       {numSections}");
            Console.WriteLine($"Entry point RVA: 0x{entryPointRva:X}");

            // Allocate SizeOfImage
            nint baseAddress = 0;
            nuint regionSize = (nuint)sizeOfImage;

            int status = NtAllocateVirtualMemory(
                -1,
                ref baseAddress,
                0,
                ref regionSize,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE);

            if (status != 0)
            {
                Console.WriteLine($"NtAllocateVirtualMemory failed: 0x{status:X8}");
                return;
            }

            Console.WriteLine($"Allocated at 0x{baseAddress:X16} (size: 0x{regionSize:X})");

            // Copy headers
            Marshal.Copy(peData, 0, baseAddress, sizeOfHeaders);

            // Copy sections
            int sectionTableOffset = e_lfanew + 0x18 + sizeOfOptionalHeader;
            for (int i = 0; i < numSections; i++)
            {
                int secOffset = sectionTableOffset + i * 40;
                int virtualSize = BitConverter.ToInt32(peData, secOffset + 0x08);
                int virtualAddress = BitConverter.ToInt32(peData, secOffset + 0x0C);
                int rawDataSize = BitConverter.ToInt32(peData, secOffset + 0x10);
                int rawDataPtr = BitConverter.ToInt32(peData, secOffset + 0x14);

                int copySize = Math.Min(rawDataSize, virtualSize);
                if (copySize > 0 && rawDataPtr > 0)
                {
                    Marshal.Copy(peData, rawDataPtr, baseAddress + virtualAddress, copySize);
                }

                // Read section name for display
                byte[] nameBytes = new byte[8];
                Array.Copy(peData, secOffset, nameBytes, 0, 8);
                string name = System.Text.Encoding.ASCII.GetString(nameBytes).TrimEnd('\0');
                Console.WriteLine($"  {name,-8} VA=0x{virtualAddress:X6} RawSize=0x{rawDataSize:X} VirtSize=0x{virtualSize:X}");
            }

            nint entryPoint = baseAddress + entryPointRva;
            Console.WriteLine($"Entry point VA:  0x{entryPoint:X16}");
            Console.WriteLine("Calling entry point...");

            var loader = Marshal.GetDelegateForFunctionPointer<LoaderEntry>(entryPoint);
            nuint result = loader(0, 0, 0);

            Console.WriteLine($"Loader returned: 0x{result:X}");
        }
    }
}
