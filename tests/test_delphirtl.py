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


def test_compare_exit_allows_one_or_two_calls_of_a_flag_routine():
    """`@PStrCmp` ends `cmp ...; pop ...; ret`: its flags are the result, so 1 call followed by a jump is enough."""
    assert R.leaves_compare_flags(["PUSH", "CMP", "POP", "MOV", "POP"])
    assert R.leaves_compare_flags(["TEST", "NOP"])
    assert not R.leaves_compare_flags(["CMP", "SETZ"])              # a bool in AL, flags not the result
    assert not R.leaves_compare_flags(["CMP", "XOR"])               # xor eax,eax before the return
    assert not R.leaves_compare_flags(["MOV", "POP"])
    assert R.is_flag_routine([True], compare_exit=True)
    assert R.is_flag_routine([True, True], compare_exit=True)
    assert not R.is_flag_routine([True, False], compare_exit=True)
    assert not R.is_flag_routine([True, True])                      # without the exit shape 3 calls are needed


def test_only_equality_consumers_read_zf_alone():
    assert not R.needs_all_flags("JZ") and not R.needs_all_flags("setnz")
    assert R.needs_all_flags("JL") and R.needs_all_flags("JBE") and R.needs_all_flags("SETG") and R.needs_all_flags("SBB")
    assert not R.flag_consumer("JECXZ")


def test_frame_layout_puts_ebp_inside_a_stable_structure():
    """Parent locals at [EBP-0x14c] become fields of a structure the child's `parent_frame` points into."""
    back, size, fields = R.frame_layout([(-336, 1, "local_150"), (-340, 4, "local_154"), (-340, 4, "dup"),
                                         (8, 4, "arg"), (-100, 0, "empty"), (-336, 4, "local_150")], 628, 0)
    assert back == 636 and size == 636 + 16                      # EBP lies 636 bytes in; the argument ends 16 bytes beyond
    at = {n: o for o, _l, n in fields}
    assert at["local_150"] - at["local_154"] == 4 and at["arg"] == back + 8 + R.EBP_BIAS
    assert "dup" not in at and "empty" not in at                # overlap and zero length dropped
    assert len([1 for _o, _l, n in fields if n == "local_150"]) == 1
    # renaming a variable or adding one inside the frame keeps the pointer offset (stable pointer type)
    assert R.frame_layout([(-336, 4, "bytesRead"), (8, 4, "arg")], 628, 0)[:2] == (back, size)
