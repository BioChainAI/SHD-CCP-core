// Optional hosted C# codec; requires standard .NET runtime, not for bare metal.
using System;
namespace FractalOS {
    public readonly record struct Fields(uint Core, byte Scale, byte StreamSlot,
        byte FormId, byte StepIndex, byte Gate, byte Structure, byte WheelUnit, byte CycleStep);
    public static class Shdccp {
        public static byte[] Encode(Fields f) {
            if (f.Scale>15 || f.StreamSlot>15 || f.FormId>15 || f.StepIndex>15 ||
                f.Structure>3 || f.WheelUnit>7 || f.CycleStep>7) throw new ArgumentOutOfRangeException();
            // SHDCCP-EINSTEIN-2: Form ID at bits 60-63.
            ulong w=f.Core | ((ulong)f.Scale<<32) | ((ulong)f.StreamSlot<<36) |
                ((ulong)f.StepIndex<<40) | ((ulong)f.Gate<<44) | ((ulong)f.Structure<<52) |
                ((ulong)f.WheelUnit<<54) | ((ulong)f.CycleStep<<57) | ((ulong)f.FormId<<60);
            var result=new byte[8];
            for (int i=7;i>=0;i--) {result[i]=(byte)w;w>>=8;}
            return result;
        }
        // An SHDCCP-EINSTEIN-1 word (Form ID at bits 40-43, carrier kind EINSTEIN1_TILES) in the new layout. Lossless.
        public static ulong Upgrade(ulong v1) =>
            (((v1>>40)&15UL)<<60) | ((v1>>44)<<40) | (v1 & 0xFFFFFFFFFFUL);
    }
}
