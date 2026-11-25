// Kit.Time: seconds since the Unix epoch as an int over the proleptic
// Gregorian calendar, years 0000..9999 (what four digits can spell). FromCivil
// validates a date (leap years, days per month) and ToCivil inverts it: the
// year and the month are found by a bounded search over DaysBeforeYear and
// DaysBeforeMonth (at most 21 and 11 steps) rather than by a closed form, so
// the inversion proof is linear. FromRfc3339 reads YYYY-MM-DDTHH:MM:SS(.f+)?Z
// (the fraction is truncated; 'Z' only) and ToRfc3339 writes the 20-character
// form. Kit.Der reads its UTCTime and GeneralizedTime through FromCivil.
include "../std/Wrappers.dfy"

module Kit.Time {
  import opened Std.Wrappers

  /** A calendar date and time of day: year, month, day, hour, minute, second. */
  datatype Civil = Civil(year: int, month: int, day: int, hour: int, minute: int, second: int)

  /** Holds for a leap year of the proleptic Gregorian calendar. */
  predicate IsLeap(y: int) { y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) }

  /** The days of month m in year y; requires 1 <= m <= 12. */
  function DaysInMonth(y: int, m: int): int
    requires 1 <= m <= 12
  {
    if m == 2 then (if IsLeap(y) then 29 else 28) else if m == 4 || m == 6 || m == 9 || m == 11 then 30 else 31
  }

  /** Days from 0000-01-01 to y-01-01 (year 0 is a leap year). */
  function DaysBeforeYear(y: int): int
    requires y >= 0
  {
    365 * y + (y + 3) / 4 - (y + 99) / 100 + (y + 399) / 400
  }

  /** Days from y-01-01 to y-m-01; m = 13 gives the length of the year. */
  function DaysBeforeMonth(y: int, m: int): int
    requires 1 <= m <= 13
    decreases m
  {
    if m == 1 then 0 else DaysBeforeMonth(y, m - 1) + DaysInMonth(y, m - 1)
  }

  /** The last year four digits can spell, 9999. */
  const MaxYear: int := 9999

  /** DaysBeforeYear(1970). */
  const EpochDays: int := 719528 // DaysBeforeYear(1970)

  /** DaysBeforeYear(MaxYear + 1): the day count every date stays below. */
  const DayDays: int := 3652425 // DaysBeforeYear(MaxYear + 1)

  /** 0000-01-01T00:00:00Z in seconds since the epoch. */
  const MinTime: int := -62167219200 // 0000-01-01T00:00:00Z

  /** 9999-12-31T23:59:59Z in seconds since the epoch. */
  const MaxTime: int := 253402300799 // 9999-12-31T23:59:59Z

  /** Holds when c is a real date and time: year 0000..9999, the day within its month, the time of day in range. */
  predicate ValidCivil(c: Civil) {
    0 <= c.year <= MaxYear && 1 <= c.month <= 12 && 1 <= c.day <= DaysInMonth(c.year, c.month)
    && 0 <= c.hour < 24 && 0 <= c.minute < 60 && 0 <= c.second < 60
  }

  /** Seconds since the Unix epoch of a valid c. */
  function Seconds(c: Civil): int
    requires ValidCivil(c)
  {
    (DaysBeforeYear(c.year) + DaysBeforeMonth(c.year, c.month) + c.day - 1 - EpochDays) * 86400
    + c.hour * 3600 + c.minute * 60 + c.second
  }

  /** Seconds since the epoch of the given fields, or None when they are not a valid date and time (leap years
      and month lengths checked). */
  function FromCivil(y: int, m: int, d: int, h: int, mi: int, s: int): Option<int> {
    var c := Civil(y, m, d, h, mi, s);
    if ValidCivil(c) then Some(Seconds(c)) else None
  }

  /** Holds for a time between MinTime and MaxTime. */
  predicate InRange(t: int) { MinTime <= t <= MaxTime }

  /** The year containing day number days, searched up from y (at most 21 steps from days / 366). */
  function YearFrom(days: int, y: int): (r: int)
    requires 0 <= y <= MaxYear && DaysBeforeYear(y) <= days < DayDays
    ensures y <= r <= MaxYear && DaysBeforeYear(r) <= days < DaysBeforeYear(r + 1)
    decreases MaxYear - y
  {
    if DaysBeforeYear(y + 1) <= days then YearFrom(days, y + 1) else y
  }

  /** The month of year y containing day-of-year doy, searched up from m (at most 11 steps). */
  function MonthFrom(y: int, doy: int, m: int): (r: int)
    requires 1 <= m <= 12 && DaysBeforeMonth(y, m) <= doy < DaysBeforeMonth(y, 13)
    ensures 1 <= r <= 12 && DaysBeforeMonth(y, r) <= doy < DaysBeforeMonth(y, r + 1)
    decreases 12 - m
  {
    if m < 12 && DaysBeforeMonth(y, m + 1) <= doy then MonthFrom(y, doy, m + 1) else m
  }

  /** The date and time of t, with Seconds(ToCivil(t)) == t; requires InRange(t). */
  function ToCivil(t: int): (c: Civil)
    requires InRange(t)
    ensures ValidCivil(c) && Seconds(c) == t
  {
    var days, sod := t / 86400 + EpochDays, t % 86400;
    DaysBeforeYearBound(days / 366);
    var y := YearFrom(days, days / 366);
    YearLength(y);
    var doy := days - DaysBeforeYear(y);
    var m := MonthFrom(y, doy, 1);
    Civil(y, m, doy - DaysBeforeMonth(y, m) + 1, sod / 3600, sod % 3600 / 60, sod % 60)
  }

  /** Holds for an ASCII digit. */
  predicate IsDigit(c: char) { '0' <= c <= '9' }

  /** The digit character of n; requires 0 <= n < 10. */
  function Digit(n: int): char requires 0 <= n < 10 { ('0' as int + n) as char }

  /** n as two decimal digits. */
  function Dec2(n: int): string requires 0 <= n < 100 { [Digit(n / 10), Digit(n % 10)] }

  /** n as four decimal digits. */
  function Dec4(n: int): string requires 0 <= n < 10000 { [Digit(n / 1000), Digit(n / 100 % 10), Digit(n / 10 % 10), Digit(n % 10)] }

  /** The 20-character form YYYY-MM-DDTHH:MM:SSZ of t; requires InRange(t). */
  function ToRfc3339(t: int): string
    requires InRange(t)
  {
    var c := ToCivil(t);
    Dec4(c.year) + "-" + Dec2(c.month) + "-" + Dec2(c.day) + "T" + Dec2(c.hour) + ":" + Dec2(c.minute) + ":" + Dec2(c.second) + "Z"
  }

  /** The w-digit decimal at s[i .. i + w]; None unless all digits. */
  function Num(s: string, i: nat, w: nat): Option<int>
    requires i + w <= |s|
    ensures Num(s, i, w).Some? ==> 0 <= Num(s, i, w).value
    decreases w
  {
    if w == 0 then Some(0)
    else if !IsDigit(s[i + w - 1]) then None
    else match Num(s, i, w - 1) {
      case None => None
      case Some(n) => Some(n * 10 + (s[i + w - 1] as int - '0' as int))
    }
  }

  /** The index just past the run of digits starting at i. */
  function SkipDigits(s: string, i: nat): (j: nat)
    requires i <= |s|
    ensures i <= j <= |s|
    decreases |s| - i
  {
    if i < |s| && IsDigit(s[i]) then SkipDigits(s, i + 1) else i
  }

  /** Seconds since the epoch of YYYY-MM-DDTHH:MM:SS(.f+)?Z (the fraction dropped, 'Z' only); None for any other
      shape or an invalid date. */
  function FromRfc3339(s: string): Option<int> {
    if |s| < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' then None
    else
      var end := if s[19] == '.' then SkipDigits(s, 20) else 19;
      if (s[19] == '.' && end == 20) || end + 1 != |s| || s[end] != 'Z' then None
      else match (Num(s, 0, 4), Num(s, 5, 2), Num(s, 8, 2), Num(s, 11, 2), Num(s, 14, 2), Num(s, 17, 2)) {
        case (Some(y), Some(m), Some(d), Some(h), Some(mi), Some(sec)) => FromCivil(y, m, d, h, mi, sec)
        case _ => None
      }
  }

  // ---------------------------------------------------------------------------
  // Proofs (ghost only).

  /** Proof helper for ToCivil. */
  lemma DaysBeforeYearBound(y: int)
    requires y >= 0
    ensures DaysBeforeYear(y) <= 366 * y
  {}

  /** Year y adds 366 days to DaysBeforeYear if it is leap, else 365. */
  lemma YearStep(y: int)
    requires y >= 0
    ensures DaysBeforeYear(y + 1) == DaysBeforeYear(y) + (if IsLeap(y) then 366 else 365)
  {
    assert y == 4 * (y / 4) + y % 4 && y == 100 * (y / 100) + y % 100 && y == 400 * (y / 400) + y % 400;
  }

  /** The length of year y summed over its months equals DaysBeforeYear(y + 1) - DaysBeforeYear(y). */
  lemma YearLength(y: int)
    requires y >= 0
    ensures DaysBeforeMonth(y, 13) == DaysBeforeYear(y + 1) - DaysBeforeYear(y)
  {
    YearStep(y);
  }

  /** Proof helper for SecondsMonotone. */
  lemma DaysBeforeYearMonotone(a: int, b: int)
    requires 0 <= a < b
    ensures DaysBeforeYear(a + 1) <= DaysBeforeYear(b)
    decreases b - a
  {
    if a + 1 < b { YearStep(a + 1); DaysBeforeYearMonotone(a + 1, b); }
  }

  /** Proof helper for SecondsMonotone. */
  lemma DaysBeforeMonthMonotone(y: int, a: int, b: int)
    requires 1 <= a < b <= 13
    ensures DaysBeforeMonth(y, a) < DaysBeforeMonth(y, b)
    decreases b - a
  {
    if a + 1 < b { DaysBeforeMonthMonotone(y, a + 1, b); }
  }

  /** Holds when a is earlier than b, field by field. */
  ghost predicate Before(a: Civil, b: Civil) {
    a.year < b.year || (a.year == b.year && (a.month < b.month || (a.month == b.month && (a.day < b.day
    || (a.day == b.day && (a.hour < b.hour || (a.hour == b.hour && (a.minute < b.minute || (a.minute == b.minute && a.second < b.second)))))))))
  }

  /** Civil order is seconds order: an earlier date and time has fewer seconds. */
  lemma SecondsMonotone(a: Civil, b: Civil)
    requires ValidCivil(a) && ValidCivil(b) && Before(a, b)
    ensures Seconds(a) < Seconds(b)
  {
    var da := DaysBeforeYear(a.year) + DaysBeforeMonth(a.year, a.month) + a.day - 1;
    var db := DaysBeforeYear(b.year) + DaysBeforeMonth(b.year, b.month) + b.day - 1;
    if a.year < b.year {
      YearLength(a.year);
      DaysBeforeMonthMonotone(a.year, a.month, 13);
      DaysBeforeYearMonotone(a.year, b.year);
      assert da < db;
    } else if a.month < b.month {
      DaysBeforeMonthMonotone(a.year, a.month + 1, b.month + 1);
      assert da < db;
    } else if a.day < b.day {
      assert da < db;
    } else {
      assert da == db;
    }
  }

  /** Proof helper for Rfc3339RoundTrip. */
  lemma NumDec2(s: string, i: nat, n: int)
    requires 0 <= n < 100 && i + 2 <= |s| && s[i] == Dec2(n)[0] && s[i + 1] == Dec2(n)[1]
    ensures Num(s, i, 2) == Some(n)
  {}

  /** Proof helper for Rfc3339RoundTrip. */
  lemma NumDec4(s: string, i: nat, n: int)
    requires 0 <= n < 10000 && i + 4 <= |s| && s[i] == Dec4(n)[0] && s[i + 1] == Dec4(n)[1] && s[i + 2] == Dec4(n)[2] && s[i + 3] == Dec4(n)[3]
    ensures Num(s, i, 4) == Some(n)
  {
    assert Num(s, i, 1) == Some(n / 1000);
    assert Num(s, i, 2) == Some(n / 100);
    assert Num(s, i, 3) == Some(n / 10);
  }

  /** Reading back what ToRfc3339 wrote gives the time: FromRfc3339(ToRfc3339(t)) == Some(t) on InRange. */
  lemma Rfc3339RoundTrip(t: int)
    requires InRange(t)
    ensures FromRfc3339(ToRfc3339(t)) == Some(t)
  {
    var c := ToCivil(t);
    var s := ToRfc3339(t);
    assert |s| == 20;
    NumDec4(s, 0, c.year);
    NumDec2(s, 5, c.month);
    NumDec2(s, 8, c.day);
    NumDec2(s, 11, c.hour);
    NumDec2(s, 14, c.minute);
    NumDec2(s, 17, c.second);
  }
}
