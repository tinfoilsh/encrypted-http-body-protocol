/*******************************************************************************
 *  Copyright by the contributors to the Dafny Project
 *  SPDX-License-Identifier: MIT
 *******************************************************************************/

/** This module provides various kinds of failure-compatible datatypes, including Option.
- Option<R> (Some or None) with a type parameter R that is the type of the Some value
- Outcome<E> (Pass or Fail) with a type parameter E that is the type of a failure value
- Result<R,E> which has both a value type and a failure type
All three of these may be used with `:-` as Dafny failure-compatible types

The module also defines two forms of `Need`, that check the truth of a predicate and
return a failure value if false.
 */
module Std.Wrappers {

  /** This datatype is the conventional Some/None datatype that is often used
      in place of a reference or null.
   */
  datatype Option<+T> = None | Some(value: T) {

  }

  /** A Success/Failure failure-compatible datatype that carries either a success value or an error value */
  datatype Result<+R, +E> = | Success(value: R) | Failure(error: E) {

  }

}
