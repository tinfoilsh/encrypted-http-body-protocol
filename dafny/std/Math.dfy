/*******************************************************************************
 *  Copyright by the contributors to the Dafny Project
 *  SPDX-License-Identifier: MIT
 *******************************************************************************/

/** Defines various integer-math functions */
module Std.Math {

  /** Minimum of two integers  */
  function Min(a: int, b: int): int
  {
    if a < b
    then a
    else b
  }

  /** Maximum of two integers  */
  function Max(a: int, b: int): int
  {
    if a < b
    then b
    else a
  }

}
