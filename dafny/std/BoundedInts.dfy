/** 
Defines symbolic names for various powers of 2 and newtypes for various common restricted-range int types. 
*/
module Std.BoundedInts {

  const TWO_TO_THE_8:   int := 0x100
  const TWO_TO_THE_16:  int := 0x1_0000
  const TWO_TO_THE_32:  int := 0x1_00000000
  const TWO_TO_THE_64:  int := 0x1_00000000_00000000

  newtype uint8 = x: int   | 0 <= x < TWO_TO_THE_8
  newtype uint16 = x: int  | 0 <= x < TWO_TO_THE_16
  newtype uint32 = x: int  | 0 <= x < TWO_TO_THE_32
  newtype uint64 = x: int  | 0 <= x < TWO_TO_THE_64

  type byte = uint8
  type bytes = seq<byte>
}
