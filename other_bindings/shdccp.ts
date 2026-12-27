// Reference typescript codec (ES2020 BigInt); no Form validation or security.
// encode/decode: SHDCCP-EINSTEIN-2, Form ID at bits 60-63. encodeV1/decodeV1: SHDCCP-EINSTEIN-1
// (Form ID at bits 40-43), the carrier kind EINSTEIN1_TILES.
export interface Fields {
  core:number; scale:number; stream_slot:number; form_id:number;
  step_index:number; gate:number; structure:number; wheel_unit:number; cycle_step:number;
}
type Layout = [keyof Fields,number,number][];
const V2:Layout = [
  ['core',0,32],['scale',32,4],['stream_slot',36,4],['step_index',40,4],
  ['gate',44,8],['structure',52,2],['wheel_unit',54,3],['cycle_step',57,3],['form_id',60,4]
];
const V1:Layout = [
  ['core',0,32],['scale',32,4],['stream_slot',36,4],['form_id',40,4],
  ['step_index',44,4],['gate',48,8],['structure',56,2],['wheel_unit',58,3],['cycle_step',61,3]
];
function write(defs:Layout,f:Fields):Uint8Array {
  let v=0n;
  for (const [key,offset,width] of defs) {
    const n=f[key];
    if(!Number.isSafeInteger(n) || n<0 || n>=2**width) throw new RangeError(key);
    v |= BigInt(n)<<BigInt(offset);
  }
  const out=new Uint8Array(8);
  for(let i=7;i>=0;i--){out[i]=Number(v & 255n);v>>=8n;}
  return out;
}
function read(defs:Layout,b:Uint8Array):Fields {
  if(b.length!==8) throw new RangeError('8-byte wire word required');
  let w=0n;for(const x of b) w=(w<<8n)|BigInt(x);
  const obj={} as Fields;
  for(const [key,offset,width] of defs)
    obj[key]=Number((w>>BigInt(offset))&((1n<<BigInt(width))-1n));
  return obj;
}
export const encode=(f:Fields)=>write(V2,f);
export const decode=(b:Uint8Array)=>read(V2,b);
export const encodeV1=(f:Fields)=>write(V1,f);
export const decodeV1=(b:Uint8Array)=>read(V1,b);
export const upgrade=(b:Uint8Array)=>encode(decodeV1(b));
export const downgrade=(b:Uint8Array)=>encodeV1(decode(b));
