// Class Result<R, E>
// Dafny class Result<R, E> compiled into Java
package Std.Wrappers;

@SuppressWarnings({"unchecked", "deprecation"})
public abstract class Result<R, E> {
  protected dafny.TypeDescriptor<R> _td_R;
  protected dafny.TypeDescriptor<E> _td_E;
  public Result(dafny.TypeDescriptor<R> _td_R, dafny.TypeDescriptor<E> _td_E) {
    this._td_R = _td_R;
    this._td_E = _td_E;
  }
  public static <R, E> dafny.TypeDescriptor<Result<R, E>> _typeDescriptor(dafny.TypeDescriptor<R> _td_R, dafny.TypeDescriptor<E> _td_E) {
    return (dafny.TypeDescriptor<Result<R, E>>) (dafny.TypeDescriptor<?>) dafny.TypeDescriptor.<Result<R, E>>referenceWithInitializer(Result.class, () -> Result.<R, E>Default(_td_R, _td_E, _td_R.defaultValue()));
  }

  public static <R, E> Result<R, E> Default(dafny.TypeDescriptor<R> _td_R, dafny.TypeDescriptor<E> _td_E, R _default_R) {
    return Result.<R, E>create_Success(_td_R, _td_E, _default_R);
  }
  public static <R, E> Result<R, E> create_Success(dafny.TypeDescriptor<R> _td_R, dafny.TypeDescriptor<E> _td_E, R value) {
    return new Result_Success<R, E>(_td_R, _td_E, value);
  }
  public static <R, E> Result<R, E> create_Failure(dafny.TypeDescriptor<R> _td_R, dafny.TypeDescriptor<E> _td_E, E error) {
    return new Result_Failure<R, E>(_td_R, _td_E, error);
  }
  public boolean is_Success() { return this instanceof Result_Success; }
  public boolean is_Failure() { return this instanceof Result_Failure; }
  public R dtor_value() {
    Result<R, E> d = this;
    return ((Result_Success<R, E>)d)._value;
  }
  public E dtor_error() {
    Result<R, E> d = this;
    return ((Result_Failure<R, E>)d)._error;
  }
}
