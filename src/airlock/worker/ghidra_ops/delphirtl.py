"""Calls of Delphi x86 runtime routines that the decompiler reads wrong (post-analysis fixup, DESIGN 11 "Delphi").

The ``register`` prototypes of ``pascalconv`` cover the arguments in EAX, EDX and ECX. Three shapes of the
Delphi runtime still lose information, whatever the routine is called (the pass looks at code shapes, so it
needs no name and works with the names of any knowledge base):

* ``@DynArraySetLength`` (``SetLength`` of a dynamic array) is a thunk ``PUSH ESP; ADD [ESP], 4; CALL real;
  RET``: the caller pushes the new lengths, loads the array in EAX, the type information in EDX and the number
  of dimensions in ECX, and pops the lengths itself. The decompiler showed ``f(&arr, type, 1)`` and dropped
  the pushed length. The thunk gets a fourth, stack, parameter (the first length) and the varargs flag.
* ``@LStrCmp`` and the other comparison routines (``@PStrCmp``, ``@AStrCmp``, ``@WStrCmp``, ``@SetEq``)
  return their result in the flags: the caller reads it with a conditional jump straight after the call. The
  decompiler took the call for a procedure and the comparison used stale flags. A routine whose calls are
  (nearly) always followed by a conditional jump or ``SETcc`` returns a ``bool`` in ``ZF``.
* A nested procedure gets the frame pointer of its parent as the last argument (``PUSH EBP`` before the
  call), and reaches the parent's locals through it (``param_4 + -0x14c``). That parameter is named
  ``parent_frame`` and the function gets a plate comment.

Pure helpers first (unit-tested), the Ghidra part below. Idempotent: a function the pass changed has a user
defined signature, a nested procedure a parameter named ``parent_frame``.
"""

from __future__ import annotations

from typing import Any

THUNK_HEAD = bytes.fromhex("54830424" "04" "e8")       # PUSH ESP; ADD dword [ESP], 4; CALL rel32
THUNK_SIZE = 11                                         # ... then RET
MAX_SITES = 200          # calls examined per function
MIN_FLAG_SITES = 3       # calls a flag routine needs
FLAG_SHARE = 0.9         # share of the calls followed by a conditional jump
MIN_NESTED_SITES = 1
NESTED_SHARE = 0.8
PUSH_WINDOW = 14         # instructions before a call searched for ``PUSH EBP``
LINK_MEM = ("DWORDPTR[EBP+0X8]", "[EBP+0X8]")      # the frame link a nested procedure received
PUSH_EBP, PUSH_LINK = 1, 2
FRAME_NAME = "parent_frame"
NESTED_NOTE = ("nested procedure: parent_frame is the frame pointer (EBP) of the enclosing procedure; "
               "its locals are at negative offsets from it")


def is_dynarr_thunk(code: bytes) -> bool:
    """``PUSH ESP; ADD dword ptr [ESP], 4; CALL rel32; RET``: the entry of ``DynArraySetLength``."""
    return len(code) == THUNK_SIZE and code[:6] == THUNK_HEAD and code[10] == 0xC3


def flag_consumer(mnemonic: str) -> bool:
    """A conditional jump or ``SETcc`` / ``CMOVcc`` / ``ADC`` / ``SBB`` that reads flags set before it."""
    m = mnemonic.upper()
    return (m.startswith("J") and m not in ("JMP", "JMPF")) or m.startswith(("SET", "CMOV")) or m in ("ADC", "SBB")


def is_flag_routine(followed: list[bool]) -> bool:
    """``followed[i]``: call ``i`` is directly followed by a flag consumer."""
    n = len(followed)
    return n >= MIN_FLAG_SITES and sum(followed) >= FLAG_SHARE * n


def is_nested(pushed: list[bool]) -> bool:
    """``pushed[i]``: call ``i`` pushes EBP (the caller's frame) as its last stack argument."""
    n = len(pushed)
    return n >= MIN_NESTED_SITES and sum(pushed) >= NESTED_SHARE * n


# -- Ghidra part ------------------------------------------------------------------------------------

def _call_sites(refman: Any, listing: Any, entry: Any) -> list[Any]:
    out = []
    for r in refman.getReferencesTo(entry):
        if not r.getReferenceType().isCall():
            continue
        ins = listing.getInstructionAt(r.getFromAddress())
        if ins is not None:
            out.append(ins)
            if len(out) >= MAX_SITES:
                break
    return out


def _norm(ins: Any, i: int) -> str:
    return str(ins.getDefaultOperandRepresentation(i)).replace(" ", "").upper()


def _frame_push(call: Any) -> int:
    """How ``call`` passes a frame link: ``PUSH_EBP`` when the last ``PUSH`` before it (back to the previous
    call or branch) pushes EBP, ``PUSH_LINK`` when it pushes the caller's own frame link ``[EBP + 8]`` (or a
    register loaded from it: a nested procedure that calls a sibling), else 0. No push comes after it, so it
    is the last stack argument (a try frame ``PUSH EBP; PUSH label; PUSH FS:[EAX]`` and the prologue push
    of EBP have pushes after them)."""
    cur = call.getPrevious()
    for _ in range(PUSH_WINDOW):
        if cur is None:
            return 0
        ft = cur.getFlowType()
        if ft.isCall() or ft.isJump() or ft.isTerminal():
            return 0
        if str(cur.getMnemonicString()).upper() == "PUSH":
            op = _norm(cur, 0)
            if op == "EBP":
                return PUSH_EBP
            if op in LINK_MEM or (op in ("EAX", "ECX", "EDX", "EBX", "ESI", "EDI") and _loaded_from_link(cur, op)):
                return PUSH_LINK
            return 0
        cur = cur.getPrevious()
    return 0


def _loaded_from_link(push: Any, reg: str) -> bool:
    cur = push.getPrevious()
    for _ in range(PUSH_WINDOW):
        if cur is None or cur.getFlowType().isCall() or cur.getFlowType().isJump():
            return False
        if str(cur.getMnemonicString()).upper() == "MOV" and cur.getNumOperands() == 2 and _norm(cur, 0) == reg:
            return _norm(cur, 1) in LINK_MEM
        cur = cur.getPrevious()
    return False


def _followed_by_flags(call: Any) -> bool:
    nxt = call.getNext()
    return nxt is not None and flag_consumer(str(nxt.getMnemonicString()))


def _clone(params: list[Any], program: Any) -> list[Any]:
    from ghidra.program.model.listing import ParameterImpl  # type: ignore
    from ghidra.program.model.symbol import SourceType  # type: ignore
    return [ParameterImpl(None if p.getSource() == SourceType.DEFAULT else p.getName(), p.getDataType(),
                          p.getVariableStorage(), program) for p in params]


def _set_dynarr(program: Any, f: Any) -> bool:
    from ghidra.program.model.data import (IntegerDataType, PointerDataType, Undefined4DataType,  # type: ignore
                                           VoidDataType)
    from ghidra.program.model.listing import Function, ParameterImpl, VariableStorage  # type: ignore
    from ghidra.program.model.symbol import SourceType  # type: ignore
    from java.util import ArrayList  # type: ignore
    lang = program.getLanguage()
    stack = program.getAddressFactory().getStackSpace()
    ptr = PointerDataType(VoidDataType.dataType, 4)
    params = ArrayList()
    params.add(ParameterImpl("arr", PointerDataType(ptr, 4), VariableStorage(program, [lang.getRegister("EAX")]),
                             program))
    params.add(ParameterImpl("typeinfo", ptr, VariableStorage(program, [lang.getRegister("EDX")]), program))
    params.add(ParameterImpl("dims", IntegerDataType.dataType, VariableStorage(program, [lang.getRegister("ECX")]),
                             program))
    params.add(ParameterImpl("len1", Undefined4DataType.dataType, VariableStorage(program, stack.getAddress(4), 4),
                             program))
    try:
        f.replaceParameters(params, Function.FunctionUpdateType.CUSTOM_STORAGE, True, SourceType.USER_DEFINED)
        f.setReturnType(VoidDataType.dataType, SourceType.USER_DEFINED)
        f.setStackPurgeSize(0)
        f.setVarArgs(True)
    except Exception:  # noqa: BLE001  one odd function must not stop the pass
        return False
    return True


def _set_flag_result(program: Any, f: Any) -> bool:
    from ghidra.program.model.data import BooleanDataType  # type: ignore
    from ghidra.program.model.listing import Function, ReturnParameterImpl, VariableStorage  # type: ignore
    from ghidra.program.model.symbol import SourceType  # type: ignore
    from java.util import ArrayList  # type: ignore
    zf = program.getLanguage().getRegister("ZF")
    if zf is None:
        return False
    params = ArrayList()
    for p in _clone(list(f.getParameters()), program):
        params.add(p)
    try:
        ret = ReturnParameterImpl(BooleanDataType.dataType, VariableStorage(program, [zf]), program)
        f.updateFunction(None, ret, params, Function.FunctionUpdateType.CUSTOM_STORAGE, True, SourceType.USER_DEFINED)
    except Exception:  # noqa: BLE001
        return False
    return True


def _live_registers(program: Any, f: Any) -> int | None:
    """Position (1 to 3) of the last of EAX, EDX, ECX that ``f`` reads before it writes it (0: none); None
    when the function is too big to examine."""
    from ghidra.program.model.lang import Register  # type: ignore
    from . import pascalconv

    def callee_regs(c: Any) -> int:
        return max((pascalconv._reg_position(n) for n in pascalconv._reg_params(list(c.getParameters()))), default=0)

    nodes = pascalconv._cfg(program.getListing(), f, Register, callee_regs)
    return pascalconv.live_regs(nodes, int(f.getEntryPoint().getOffset())) if nodes else None


def _mark_nested(program: Any, f: Any) -> bool:
    """Name the frame link ``parent_frame``, drop the register parameters the procedure never reads (a nested
    procedure without arguments got EAX, EDX and ECX from the prototype pass because it has a stack
    argument) and add a plate comment."""
    from ghidra.program.model.data import PointerDataType, VoidDataType  # type: ignore
    from ghidra.program.model.listing import CodeUnit, Function, ParameterImpl  # type: ignore
    from ghidra.program.model.symbol import SourceType  # type: ignore
    from java.util import ArrayList  # type: ignore
    have = list(f.getParameters())
    stack_params = [p for p in have if p.isStackVariable()]
    if not stack_params or any(str(p.getName()) == FRAME_NAME for p in have):
        return False
    link = min(stack_params, key=lambda p: int(p.getStackOffset()))      # pushed last: nearest the return address
    regs = [p for p in have if p.isRegisterVariable()]
    live = _live_registers(program, f)
    keep = regs[:live] if live is not None and live < len(regs) else regs
    params = ArrayList()
    for p in have:
        if p.isRegisterVariable() and p not in keep:
            continue
        if p is link:
            params.add(ParameterImpl(FRAME_NAME, PointerDataType(VoidDataType.dataType, 4), p.getVariableStorage(),
                                     program))
        else:
            params.add(ParameterImpl(None if p.getSource() == SourceType.DEFAULT else p.getName(), p.getDataType(),
                                     p.getVariableStorage(), program))
    try:
        f.replaceParameters(params, Function.FunctionUpdateType.CUSTOM_STORAGE, True, SourceType.USER_DEFINED)
        listing = program.getListing()
        if listing.getComment(CodeUnit.PLATE_COMMENT, f.getEntryPoint()) is None:
            listing.setComment(f.getEntryPoint(), CodeUnit.PLATE_COMMENT, NESTED_NOTE)
    except Exception:  # noqa: BLE001
        return False
    return True


def apply_delphi_rtl(program: Any, is_stub: Any, monitor: Any = None) -> dict[str, int]:
    """Run the three rules over a 32-bit Delphi program (inside the caller's transaction, after
    ``pascalconv``). ``is_stub(function)`` tells the airlock stubs."""
    import jpype
    from ghidra.program.model.symbol import SourceType  # type: ignore
    out = {"dynarr": 0, "flags": 0, "nested": 0}
    listing = program.getListing()
    refman = program.getReferenceManager()
    fm = program.getFunctionManager()
    mem = program.getMemory()
    frames: dict[int, list[tuple[int, int]]] = {}        # callee -> [(push kind, entry of the caller)]
    funcs: dict[int, Any] = {}
    for f in list(fm.getFunctions(True)):
        if monitor is not None and monitor.isCancelled():
            return out
        if f.isExternal() or f.isThunk() or is_stub(f):
            continue
        entry = f.getEntryPoint()
        key = int(entry.getOffset())
        if int(f.getBody().getNumAddresses()) == THUNK_SIZE and f.getSignatureSource() != SourceType.USER_DEFINED:
            try:
                buf = jpype.JArray(jpype.JByte)(THUNK_SIZE)
                mem.getBytes(entry, buf)
                code = bytes(b & 0xFF for b in buf)
            except Exception:  # noqa: BLE001
                code = b""
            if is_dynarr_thunk(code) and _set_dynarr(program, f):
                out["dynarr"] += 1
                continue
        sites = _call_sites(refman, listing, entry)
        if not sites:
            continue
        if f.getSignatureSource() != SourceType.USER_DEFINED and is_flag_routine([_followed_by_flags(c) for c in sites]):
            if _set_flag_result(program, f):
                out["flags"] += 1
        row = []
        for c in sites:
            caller = fm.getFunctionContaining(c.getAddress())
            row.append((_frame_push(c), int(caller.getEntryPoint().getOffset()) if caller is not None else 0))
        if any(k for k, _c in row):
            frames[key] = row
            funcs[key] = f
    nested: set[int] = set()
    done = True
    while done:         # a call that passes the caller's own frame link counts once the caller is nested
        done = False
        for key, row in frames.items():
            if key not in nested and is_nested([k == PUSH_EBP or (k == PUSH_LINK and c in nested) for k, c in row]):
                nested.add(key)
                done = True
    for key in sorted(nested):
        if _mark_nested(program, funcs[key]):
            out["nested"] += 1
    return out
