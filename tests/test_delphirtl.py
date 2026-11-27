"""Pure parts of the Delphi x86 RTL call shapes (``delphirtl``); the Ghidra part runs in the real-data suite."""
from airlock.worker.ghidra_ops import delphirtl as R


def test_dynarray_thunk_shape():
    code = bytes.fromhex("54830424" "04" "e8" "12345678" "c3")      # push esp; add [esp],4; call; ret
    assert R.is_dynarr_thunk(code)
    assert not R.is_dynarr_thunk(code[:-1] + b"\xc2")             # RET n is another routine
    assert not R.is_dynarr_thunk(code + b"\x90")
    assert not R.is_dynarr_thunk(bytes.fromhex("55") + code[1:])


def test_flag_routine_needs_conditional_jumps_after_nearly_all_calls():
    assert R.flag_consumer("JNZ") and R.flag_consumer("jl") and R.flag_consumer("SETZ")
    assert not R.flag_consumer("JMP") and not R.flag_consumer("TEST") and not R.flag_consumer("MOV")
    assert R.is_flag_routine([True] * 20 + [False] * 2)             # LStrCmp: nearly always `call; jnz`
    assert not R.is_flag_routine([True, True])                      # too few calls
    assert not R.is_flag_routine([True] * 5 + [False] * 5)          # a normal function now and then followed by a jump


def test_nested_procedure_needs_the_frame_push_at_nearly_all_calls():
    assert R.is_nested([True] * 4)
    assert R.is_nested([True] * 4 + [False])
    assert not R.is_nested([True, False])
    assert not R.is_nested([])
