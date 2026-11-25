import sys
from typing import Callable, Any, TypeVar, NamedTuple
from math import floor
from itertools import count

import module_ as module_
import _dafny as _dafny
import System_ as System_
import Std_Relations as Std_Relations
import Std_Math as Std_Math

# Module: Std_BoundedInts

class default__:
    def  __init__(self):
        pass

    @_dafny.classproperty
    def TWO__TO__THE__8(instance):
        return 256
    @_dafny.classproperty
    def TWO__TO__THE__16(instance):
        return 65536
    @_dafny.classproperty
    def TWO__TO__THE__32(instance):
        return 4294967296
    @_dafny.classproperty
    def TWO__TO__THE__64(instance):
        return 18446744073709551616

class uint8:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return int(0)
    def _Is(source__):
        return True

class uint16:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return int(0)
    def _Is(source__):
        return True

class uint32:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return int(0)
    def _Is(source__):
        return True

class uint64:
    def  __init__(self):
        pass

    @staticmethod
    def default():
        return int(0)
    def _Is(source__):
        return True
