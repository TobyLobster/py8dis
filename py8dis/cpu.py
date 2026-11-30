"""
CPU

The base class of the CPUs (Cpu). The session's CPU does most of the work of
tracing: following ('tracing') the code from its entry points to find which
bytes are code, classifying each instruction it reaches as code, and then
working out what's known about the registers and flags after each
instruction (the 'CPU state'), which the analysis after tracing uses to add
comments, find more code and name things.

Each CPU is a class derived from Cpu, in its own module: cpu6502.py (with
cpu6510.py and cpu65C02.py derived from it), cpu8080.py and cpuz80.py.
load() (see commands.py) makes the session's CPU (session.current().cpu)
from the name it's given, and go() calls its trace(). After that,
disassembly.py asks it how to name labels (label_maker(),
is_subroutine_call(), is_branch_to()), and go() has it add the 'referenced
by' comments.

Two kinds of address are used: a binary address is where a byte is in the
loaded binary (memorymanager.BinaryAddr), and a runtime address is where it
is when the code runs (memorymanager.RuntimeAddr). They differ for code
that's moved, i.e. copied elsewhere to run (see movemanager.py), and then a
move ID says which move a runtime address is in. Tracing works with binary
addresses, and labels are at runtime addresses.
"""

import classification
import collections
import copy
import config
import expression
import labelmanager
import re
import disassembly
import memorymanager
import movemanager
import session
import utils
from memorymanager import BinaryAddr, BinaryLocation
from binaryaddrtype import BinaryAddrType
from comment import OverlappingInstruction
from align import Align



class Cpu:
    """The base class of the CPUs. A CPU is responsible for:

    - decoding instructions: 'opcodes' maps each opcode to an opcode object
      (see opcode_at()). The same object is the classification of every
      instruction with that opcode (see classification.py), so its methods
      take the instruction's binary address. It says how long the
      instruction is, where the code goes after it (disassemble()), which
      addresses it refers to (update_references()), how it's written in the
      output (as_lines()) and what it does to the CPU state
      (update_cpu_state());
    - tracing: trace() follows the code from the entry points (add_entry()),
      classifying each instruction as code. A subroutine hook
      (hook_subroutine()) can say where a call to a subroutine returns to,
      for a subroutine that doesn't return normally;
    - following the CPU state: calculate_cpu_states() works out what's known
      after each instruction (e.g. known register values), as a CpuState in
      'cpu_states';
    - analysing the code once it's traced: the functions in
      'code_analysis_fns' use the CPU states to add comments and name
      constants (e.g. Cpu6502.substitute_constants()), and the snippets'
      functions (pre_trace_with_regex(), post_trace_with_regex()) and
      find_entry_points_from_effects() find more code;
    - naming: label_maker() can give some labels names of the CPU's own
      (e.g. 'return_1'), and the references to labels found while tracing
      give the 'referenced by' comments and the frequency table at the end.

    A CPU class provides 'opcodes' (in its __init__()) and its opcode
    classes; a CpuState class (with a copy() method if it can be copied
    faster than with copy.deepcopy()); 'indent_level_dict' ({binary address:
    extra indent}, for indenting loops: see config.set_indent_loops()); and
    the methods hook_subroutine(),
    get_target_binary_addr_preferring_given_move_id() (used by the opcode
    classes and commodore.py), is_subroutine_call() and is_branch_to() (used
    to name labels 'sub_...' and 'loop_...'). It can also provide
    default_subroutine_hook() (for subroutine()) and straight_runs() (used
    by effect patterns and the machine modules), and override opcode_at(),
    memory_regions() and the methods here that do nothing by default
    (find_entry_points_from_effects(), label_maker(),
    pre_trace_with_regex() and post_trace_with_regex())."""

    def __init__(self):
        """Start with no opcodes, entry points or hooks."""
        # (The CPU belongs to the session: see session.py and load(). It must
        # not read the session here, since it may be made before load() is
        # called.)

        # The subroutine hooks, by runtime address (see hook_subroutine())
        self.subroutine_hooks = {}
        # The opcode objects, by opcode (filled in by the derived class)
        self.opcodes = {}
        # The binary addresses still to trace, in the order they'll be traced
        # (see trace_entry_points())
        self.entry_points = []
        self.explicit_entry_points = set()  # binary addresses given as entry points by the user (or a helper like code_ptr()), not just found by tracing
        # The binary addresses added as entry points by anything but tracing
        # itself (e.g. entry(), code_ptr(), a snippet or an effect pattern):
        # code is reached there in some way that isn't a jump, call or
        # branch traced from elsewhere (see drop_traced_data())
        self.root_entry_points = set()
        # The binary addresses already traced, which aren't traced again. (So
        # nonentry() adds an address here to stop tracing there.)
        self.traced_entry_points = set()
        # Snippet matches ignored because they start in the middle of an
        # instruction (or a snippet's function rejected them), as (snippet
        # index, binary address), or (snippet index, match key) for an effect
        # pattern's: see snippethelper.SnippetRejected
        self.rejected_snippet_matches = set()
        # The functions to call (with no arguments) to analyse the code once
        # it's traced and the CPU states are known (see analyse_code())
        self.code_analysis_fns = []
        # The subroutines whose subroutine() notes have been added (see
        # comment_declared_notes())
        self.declared_notes_done = set()
        # True once trace() has finished, after which labels can be named
        # (see disassembly.py)
        self.trace_done = False

        # After we have traced to classify where the code is, we record what we
        # know about the CPU state after each instruction. This is used to
        # analyse the code. e.g. We look to see if we set a register with an
        # immediate mode constant before a subroutine call so that we can give
        # that constant a proper symbol name. (By binary address: the state
        # after the instruction there, or None if it isn't code.)
        self.cpu_states = [None] * 64*1024

        # The subroutines found to use the data after the calls to them (see
        # inline_data_hook()): whether each does (True), doesn't (False), or
        # may (None: it uses its return address), by runtime address; and
        # for those that do, what each call with data after it does (by the
        # call's binary address: 'return' or 'no_return')
        self._inline_data = {}
        self.inline_data_calls = collections.defaultdict(dict)
        self._touches_memo = {}
        self._inline_data_misses = collections.Counter()
        self._inline_data_normal = collections.Counter()


    def _addresses_in_expressions(self):
        """The runtime addresses that expressions name (e.g. a data word
        written as 'handler', or an operand '#<handler'), as a set: code
        there may be reached from that address being used (see
        join_states_at_labels())."""
        names = set()
        result = set()
        def walk(e):
            if isinstance(e, expression.Name):
                names.add(e.name)
            elif isinstance(e, expression.Raw):
                names.update(re.findall(r"[A-Za-z_.@][A-Za-z0-9_.@]*", e.text))
            elif isinstance(e, expression.LazyLeaf):
                # (The labels in it, without naming them, since this can be
                # while tracing; or, if it has none, the names in its text)
                import output
                refs = list(output.label_refs(e.lazy_string))
                if refs:
                    result.update(ref.runtime_addr for ref in refs)
                else:
                    names.update(re.findall(r"[A-Za-z_.@][A-Za-z0-9_.@]*", str(e.lazy_string)))
            elif isinstance(e, expression.Unary):
                walk(e.operand)
            elif isinstance(e, expression.Binary):
                walk(e.left)
                walk(e.right)
        for e in session.current().classifications.expressions.values():
            walk(expression.to_expr(e))
        optional_labels = session.current().disassembly.optional_labels
        optional_by_name = {ol.name: addr for addr, ol in optional_labels.items()}
        by_name = labelmanager.addresses_by_name() if names else {}
        for name in names:
            addr = by_name.get(name)
            if addr is None:
                addr = optional_by_name.get(name)
            if addr is not None:
                result.add(addr)
        return result

    # ********************************************************************************************
    # Data after a call (see inline6502.py and inlinez80.py)

    # The word for a call, in comments, e.g. "JSR"
    call_word = "call"

    def call_length(self, caller):
        """The length in bytes of the call at runtime address 'caller' (a JSR
        on the 6502 is three)."""
        return 3

    def inline_touches(self, target):
        """Whether the subroutine at runtime address 'target' might use its
        return address, from its code alone (see inline_data_hook())."""
        return False

    def inline_follow(self, target, caller):
        """What following the subroutine at runtime address 'target' finds
        for the call at runtime address 'caller': a list of
        inline6502.Result."""
        return []

    def inline_data_hook(self, target):
        """A subroutine hook (see hook_subroutine()) for the subroutine at
        runtime address 'target', if it has none, and might use the data
        after the calls to it: e.g. one that prints the string after the
        call and returns after it (see inline6502.py and inlinez80.py), or
        None if it doesn't (or config.get_find_inline_data() is False).

        It might if it uses its return address (see inline_touches(): e.g.
        it pulls it, or reads the stack). Then the hook (_inline_data_call())
        follows what it does for each call."""
        if not config.get_find_inline_data():
            return None
        target = memorymanager.RuntimeAddr(target)
        might = self._inline_data.get(target)
        if might is None and target not in self._inline_data:
            binary_addr, _ = movemanager.r2b(target)
            might = None if binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(binary_addr) and self.inline_touches(target) else False
            self._inline_data[target] = might
        if might is False:
            return None
        return self._inline_data_call

    def _inline_data_call(self, target, caller):
        """Where the code goes on after the call at runtime address
        'caller' to the subroutine at 'target', which might use the data
        after it (see inline_data_hook()), following what the subroutine
        does for this call (see inline_follow()):

        - if the ways through it that can be followed to the end all return
          to the same place later on after the call, there, with the bytes
          before it marked as data (see _mark_inline_data());
        - or, if they all end without returning (e.g. with a BRK that raises
          an error) having read bytes after the call, nowhere, with those
          bytes marked as data;
        - otherwise (e.g. if it doesn't use its return address, or a way
          through it returns to the instruction after the call, or what it
          does isn't understood) after the call, as for any subroutine.

        Once a call to it is found to have data after it, this is the
        subroutine's hook (see subroutine_hooks), so that the analysis after
        tracing knows that its calls don't simply return (see the subroutine
        summaries)."""
        target = memorymanager.RuntimeAddr(target)
        after = caller + self.call_length(caller)
        results = self.inline_follow(target, caller)
        if not any(r.touched for r in results):
            # (It doesn't use its return address, whoever calls it)
            if self._inline_data.get(target) is None:
                self._inline_data[target] = False
            return after
        returns = {r.continuation for r in results if r.outcome == "return"}
        if after in returns:
            # (After three such calls with none found to have data after it,
            # the rest are taken to be the same, without following them)
            if self._inline_data.get(target) is None:
                self._inline_data_normal[target] += 1
                if self._inline_data_normal[target] >= 3:
                    self._inline_data[target] = False
            return after
        data_end = max(r.data_end for r in results)
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(caller))
        if len(returns) == 1:
            continuation = returns.pop()
            outcome = "return"
            length = continuation - after
        elif not returns and data_end > after and any(r.outcome == "no_return" for r in results):
            continuation = None
            outcome = "no_return"
            length = data_end - after
        else:
            # (Not understood: as for any subroutine. After two such calls
            # with none found to have data after it, the rest are taken to
            # be the same, without following them)
            if self._inline_data.get(target) is None:
                self._inline_data_misses[target] += 1
                if self._inline_data_misses[target] >= 2:
                    self._inline_data[target] = False
            return after
        self._inline_data[target] = True
        self.subroutine_hooks[target] = self._inline_data_call
        self.inline_data_calls[target][binary_addr] = outcome
        if length > 0:
            self._mark_inline_data(after, length)
        return continuation

    def _mark_inline_data(self, runtime_addr, length):
        """Mark the 'length' bytes of data after a call (from runtime_addr)
        that a subroutine uses (see _inline_data_call()): as a string, if
        most of them (three quarters) are printable in the text encoding, or
        if at least two and half of them are, and three quarters of those
        that aren't control codes (below 32, e.g. a carriage return, or a
        zero at the end); otherwise as bytes. (Unless any of them is
        classified already, or isn't loaded.)"""
        import textencoding
        binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))
        if binary_addr is None or binary_addr + length > 0x10000:
            return
        if not memorymanager.is_data_loaded_at_binary_addr(binary_addr, length):
            return
        if any(classification.is_classified(binary_addr + i) for i in range(length)):
            return
        memory_binary = session.current().memory.binary
        encoding = textencoding.current()
        printable = sum(1 for i in range(length) if encoding.is_printable(memory_binary[binary_addr + i]))
        control = sum(1 for i in range(length) if memory_binary[binary_addr + i] < 32)
        if printable * 4 >= length * 3 or (printable >= 2 and printable * 2 >= length and printable * 4 >= (length - control) * 3):
            classification.add_classification(binary_addr, classification.String(length, encoding))
        else:
            classification.add_classification(binary_addr, classification.Byte(length))

    def comment_inline_data(self):
        """After the label of each subroutine found to use the data after
        the calls to it (see inline_data_hook()), a note that says so, and
        whether it returns after the data."""
        for target, calls in sorted(self.inline_data_calls.items()):
            binary_addr, move_id = movemanager.r2b(target)
            if binary_addr is None:
                continue
            outcomes = set(calls.values())
            if "return" in outcomes and "no_return" in outcomes:
                how = "returns after it, or doesn't return"
            elif "return" in outcomes:
                how = "returns after it"
            elif "no_return" in outcomes:
                how = "doesn't return"
            text = "Uses the data after each {0} to it (found by following its code), and {1}".format(self.call_word, how)
            disassembly.comment_binary(movemanager.BinaryLocation(memorymanager.BinaryAddr(binary_addr), move_id), text, word_wrap=True, indent=1, align=Align.AFTER_LABEL, auto_generated=True, priority=-2)

    # ********************************************************************************************
    # Tables (see Cpu6502.find_jump_tables() and find_data_tables(), and
    # tablesz80.py)

    def _plausible_code_start(self, binary_addr):
        """Whether the byte at binary_addr, which isn't classified yet, could
        start an instruction that a jump table points to (see
        _jump_table_entries()): an opcode other than 0 (BRK on the 6502)."""
        byte = session.current().memory.binary[binary_addr]
        return byte in self.opcodes and byte != 0

    # The most entries a jump table found by find_jump_tables() can have
    # (an index with more possible values is more likely to be bounded by
    # code that py8dis can't see, so the entries past the real ones would be
    # taken for code)
    MAX_JUMP_TABLE_ENTRIES = 64

    # The most values an index can have to size a data table: more is likely
    # to mean the index wasn't known before something that only halves it,
    # or rules out a value or two (e.g. 0 to 127 after a BPL, the even values
    # after an ASL, or all but $61 after 'cpy #$61 : bne loop')
    MAX_DATA_TABLE_INDEX_VALUES = 119

    def _table_entries(self, lo_table, hi_table, values):
        """The entries of a table of addresses (a jump table, or a table of
        pointers), with their low bytes at lo_table + each of the values and
        their high bytes at hi_table + each, as [((low byte's runtime
        address, its binary address), (high byte's runtime address, its
        binary address))], if they're all loaded, none of their bytes is
        classified or has an expression, and no two share a byte. Otherwise
        why not, as a string: 'not loaded', 'marked' or 'overlaps' (see
        _mark_jump_table())."""
        expressions = session.current().classifications.expressions
        entries = []
        table_bytes = set()
        for v in values:
            entry = []
            for table in (lo_table, hi_table):
                runtime_addr = table + v
                if runtime_addr > 0xffff:
                    return "not loaded"
                binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))
                if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                    return "not loaded"
                if classification.is_classified(binary_addr) or binary_addr in expressions:
                    return "marked"
                if binary_addr in table_bytes:
                    return "overlaps"
                table_bytes.add(binary_addr)
                entry.append((runtime_addr, binary_addr))
            entries.append(entry)
        return entries

    def _comment_address_table(self, entries, what, short):
        """Say what a table of addresses is (see _table_entries()), before
        it: 'A ...' and then 'what' (e.g. 'jump table of 7 entries (for the
        RTS at $f1c3)') for a table of words, otherwise 'The low bytes of
        ...' before its low bytes, and 'The high bytes of the ...' and then
        'short' (e.g. 'jump table') before its high bytes."""
        first_lo, first_hi = entries[0][0][1], entries[0][1][1]
        if first_hi == first_lo + 1 and all(hi[1] == lo[1] + 1 for lo, hi in entries):
            disassembly.comment_binary(first_lo, what[0].upper() + what[1:], align=Align.BEFORE_LABEL, auto_generated=True)
        else:
            disassembly.comment_binary(first_lo, "The low bytes of " + what, align=Align.BEFORE_LABEL, auto_generated=True)
            disassembly.comment_binary(first_hi, "The high bytes of the " + short, align=Align.BEFORE_LABEL, auto_generated=True)

    def _jump_table_lines(self, lo_table, hi_table, offset, indexes):
        """The control file line that marks a jump table's entries for the
        indexes (see suggest_jump_tables()), e.g. 'for i in range(9):
        rts_code_ptr(0xa99e + i, 0xa9a7 + i)'."""
        command = "rts_code_ptr" if offset == 1 else "code_ptr"
        if hi_table == lo_table + 1:
            arguments = "0x{0:04x} + i".format(lo_table)
        else:
            arguments = "0x{0:04x} + i, 0x{1:04x} + i".format(lo_table, hi_table)
        if offset not in (0, 1):
            arguments += ", offset={0}".format(offset)
        step = indexes[1] - indexes[0]
        if all(b - a == step for a, b in zip(indexes, indexes[1:])):
            if indexes[0] == 0 and step == 1:
                loop = "range({0})".format(len(indexes))
            elif step == 1:
                loop = "range({0}, {1})".format(indexes[0], indexes[-1] + 1)
            else:
                loop = "range({0}, {1}, {2})".format(indexes[0], indexes[-1] + step, step)
        else:
            loop = "({0})".format(", ".join(str(i) for i in indexes))
        return "for i in {0}: {1}({2})".format(loop, command, arguments)

    def _jump_table_entries(self, lo_table, hi_table, values, offset):
        """The indexes of the entries a jump table that wasn't marked seems
        to have (see suggest_jump_tables()): from the first of the index's
        possible values (or 0, if they aren't known; then the index goes up
        in twos for a table of words), for as long as each entry looks
        right: its bytes are loaded and not yet classified, don't have an
        expression and aren't part of an earlier entry, and the code it
        points to (its value plus 'offset') is loaded, isn't in the table,
        and is the start of an instruction (or isn't classified yet, and is
        an opcode other than BRK). A table of low bytes stops before the
        table of high bytes, and the other way round."""
        memory_binary = session.current().memory.binary
        expressions = session.current().classifications.expressions
        words = abs(hi_table - lo_table) == 1
        if values is None:
            values = range(0, 256, 2 if words else 1)
        if not words:
            # (The first table can't run into the second)
            values = [v for v in values if v < abs(hi_table - lo_table)]
        table_bytes = set()
        targets = []
        indexes = []
        for v in values:
            entry = []
            for table in (lo_table, hi_table):
                runtime_addr = table + v
                binary_addr = None
                if runtime_addr <= 0xffff:
                    binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))
                if (binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr)
                        or classification.is_classified(binary_addr) or binary_addr in expressions
                        or binary_addr in table_bytes):
                    return indexes
                entry.append(binary_addr)
            code = ((memory_binary[entry[1]] << 8 | memory_binary[entry[0]]) + offset) & 0xffff
            code_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(code))
            if code_binary is None or not memorymanager.is_data_loaded_at_binary_addr(code_binary) or code_binary in table_bytes or code_binary in entry:
                return indexes
            c = classification.get_classification(code_binary)
            if c is None:
                if not self._plausible_code_start(code_binary):
                    return indexes
            elif not c.is_code(code_binary):
                return indexes
            table_bytes.update(entry)
            targets.append(code_binary)
            indexes.append(v)
        # (An entry can't point into an entry that comes after it either)
        while indexes and any(t in table_bytes for t in targets):
            indexes.pop()
            targets.pop()
            table_bytes = set()
            for v in indexes:
                for table in (lo_table, hi_table):
                    table_bytes.add(movemanager.r2b(memorymanager.RuntimeAddr(table + v))[0])
        return indexes

    # How much evidence a run of bytes needs to look like code (see
    # note_untraced_code()): at least this many instructions, and this score
    # (2 for each call to a subroutine that the code calls, or jump to code,
    # 1 for each branch to code)
    _UNTRACED_MIN_INSTRUCTIONS = 4
    _UNTRACED_MIN_SCORE = 3

    # The bytes that could end the code before where other code starts (see
    # note_untraced_code()): {how many bytes before it: the values}
    _UNTRACED_ENDS = {}

    def _untraced_instruction(self, binary_addr):
        """The instruction at binary_addr, for note_untraced_code(), as (its
        length, its kind and the runtime address it goes to, or None), or
        None if it isn't one that code is likely to have (e.g. an
        undocumented one, or one that's more likely to be padding). The kind
        is 'call', 'branch' (conditional: the code goes on), 'branch_end'
        (an unconditional relative jump), 'jump' (an unconditional one that
        isn't relative), 'end' (a return, or a jump whose target isn't
        known) or 'next'. None for every instruction here."""
        return None

    def _call_target(self, c, binary_addr):
        """The runtime address the traced instruction c at binary_addr calls,
        if it's a call, otherwise None. None here."""
        return None

    def note_untraced_code(self):
        """Print a note listing the runs of bytes that nothing traced reaches
        but that look like code, with the entry() for each, so that the
        control file can trace them (e.g. the code that a table of addresses
        the control file doesn't mark points to). Turned off with
        config.set_untraced_code_notes(False).

        A run is bytes that aren't classified (and have no expression),
        decoded one instruction after another (see _untraced_instruction())
        from where code could start: at a label (e.g. one the control file
        gives), after a byte that could end some code (see _UNTRACED_ENDS:
        e.g. an RTS, or a JMP three bytes before), after something
        classified (not an instruction that runs on), or where another such
        run ends. It looks like code if each is an instruction that code is
        likely to have, each branch goes to the run or to the start of an
        instruction, it ends with a return or an unconditional jump (going
        on past one that a branch before it jumps over), or runs on into
        code, and it has at least _UNTRACED_MIN_INSTRUCTIONS instructions
        and a score of _UNTRACED_MIN_SCORE from calling subroutines that the
        code calls (a call to one counts 2), jumping to code (2) and
        branching to code (1). A call or jump into another run that looks
        like code counts too, so this is worked out until it settles."""
        if not config.get_untraced_code_notes():
            return
        memory_binary = session.current().memory.binary
        classifications = session.current().classifications.classifications
        expressions = session.current().classifications.expressions
        labels = session.current().labels.labels

        # The starts of the instructions, and the subroutines called, as
        # runtime addresses
        code_starts = set()
        called = set()
        for binary_addr in self.traced_entry_points:
            c = classifications[binary_addr] if binary_addr <= 0xffff else None
            if isinstance(c, self.Opcode):
                code_starts.add(movemanager.b2r(BinaryAddr(binary_addr)))
                target = self._call_target(c, binary_addr)
                if target is not None:
                    called.add(target)
        if not code_starts:
            return

        def owner(binary_addr):
            while classifications[binary_addr] is classification.INSIDE_A_CLASSIFICATION:
                binary_addr -= 1
            return classifications[binary_addr]

        def unknown(binary_addr):
            return memory_binary[binary_addr] is not None and classifications[binary_addr] is None and binary_addr not in expressions

        # The runs of bytes that aren't classified, as (start, end) binary
        # addresses (end exclusive)
        runs = []
        for start, end in memorymanager.loaded_ranges():
            b = start
            while b < end:
                if not unknown(b):
                    b += 1
                    continue
                run_start = b
                while b < end and unknown(b):
                    b += 1
                runs.append((run_start, b))

        ends = sorted(self._UNTRACED_ENDS.items())

        def after_end(p, run_start, previous_end):
            """Whether code could start at p (see above)."""
            if p == previous_end or movemanager.b2r(BinaryAddr(p)) in labels:
                return True
            if p == run_start and p > 0:
                c = owner(p - 1)
                if c is not None and not (isinstance(c, self.Opcode) and (not c.is_block_end() or c.mnemonic.lower() == "brk")):
                    return True
            return any(p >= back and memory_binary[p - back] in values for back, values in ends)

        def decode(p, run_start, run_end, other_starts, other_entries):
            """If the bytes from p look like code, (the binary address after
            them, how many instructions, the runtime addresses of the
            subroutines called, those of the code jumped or branched to,
            the runtime addresses of the instructions), otherwise None."""
            q = p
            n = 0
            score = 0
            calls = []
            jumps = []
            starts = set()
            skipped = set()
            while True:
                if q >= run_end:
                    # (It runs on into code)
                    if q == run_end and q < 0x10000 and memory_binary[q] is not None and movemanager.b2r(BinaryAddr(q)) in code_starts:
                        break
                    return None
                instruction = self._untraced_instruction(q)
                if instruction is None:
                    return None
                length, kind, target = instruction
                if q + length > run_end:
                    return None
                starts.add(movemanager.b2r(BinaryAddr(q)))
                if kind in ("branch", "branch_end"):
                    target_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(target))
                    if target in code_starts:
                        score += 1
                        jumps.append(target)
                    elif target_binary is not None and run_start <= target_binary < run_end:
                        if target_binary > q:
                            skipped.add(target_binary)
                    else:
                        return None
                elif kind == "call":
                    if target in called or target in other_entries or target in other_starts:
                        score += 2
                        calls.append(target)
                elif kind == "jump":
                    if target in code_starts or target in other_starts:
                        score += 2
                        jumps.append(target)
                q += length
                n += 1
                if kind not in ("branch_end", "jump", "end"):
                    continue
                # (The end, unless a branch before it jumps over it)
                if q in skipped and q < run_end:
                    continue
                break
            if n < self._UNTRACED_MIN_INSTRUCTIONS or score < self._UNTRACED_MIN_SCORE:
                return None
            return q, n, calls, jumps, starts

        found = []
        for _ in range(4):
            other_starts = set()
            for item in found:
                other_starts |= item[5]
            other_entries = set(movemanager.b2r(BinaryAddr(item[0])) for item in found)
            new_found = []
            for run_start, run_end in runs:
                p = run_start
                previous_end = None
                while p < run_end:
                    result = decode(p, run_start, run_end, other_starts, other_entries) if after_end(p, run_start, previous_end) else None
                    if result is None:
                        p += 1
                        continue
                    new_found.append((p,) + result)
                    p = previous_end = result[0]
            settled = [item[:2] for item in new_found] == [item[:2] for item in found]
            found = new_found
            if settled:
                break
        if not found:
            return

        hex = config.get_assembler().hex
        lines = []
        for p, q, n, calls, jumps, starts in found:
            runtime_addr = movemanager.b2r(BinaryAddr(p))
            # (Only where the runtime address is just this code's)
            if movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))[0] != p:
                continue
            what = []
            if calls:
                what.append("calls " + utils.and_list(hex(a) for a in sorted(set(calls))))
            if jumps:
                what.append("goes to " + utils.and_list(hex(a) for a in sorted(set(jumps))))
            line = "entry(0x{0:04x})".format(runtime_addr)
            lines.append("    {0:<16}# to {1}: {2}".format(line, hex(movemanager.b2r(BinaryAddr(q - 1))), ", and ".join(what)))
        if not lines:
            return
        utils.note("these bytes look like code, but nothing traced reaches them (they call subroutines that the code calls, "
                   "or jump or branch to code). If they're code, put this in the control file to trace them:\n" + "\n".join(lines))

    def _address_table_run(self, binary_addr, code_starts):
        """If binary_addr is in a table of addresses that's already marked
        (e.g. by wordentry() or code_ptr() in the control file, or a jump
        table py8dis found), (the binary address of its first byte, that of
        the byte after it, and the size of its entries: 2 for words, 1 for a
        table of the low or high bytes), otherwise None. The table is the
        entries one after another that are: a word whose value (or one
        more, for the RTS trick) is the start of an instruction (in
        'code_starts', runtime addresses) and that has an expression; or a
        byte whose expression is the low or high byte of something."""
        memory_binary = session.current().memory.binary
        classifications = session.current().classifications.classifications
        expressions = session.current().classifications.expressions

        def owner(b):
            while classifications[b] is classification.INSIDE_A_CLASSIFICATION:
                b -= 1
            return b, classifications[b]

        def entry_size(b):
            """The size of the entry that starts at b, or None if there
            isn't one."""
            if not (0 <= b <= 0xffff) or b not in expressions:
                return None
            start, c = owner(b)
            if isinstance(c, classification.Word) and (b - start) % 2 == 0:
                value = memory_binary[b] | (memory_binary[b + 1] << 8)
                if value in code_starts or ((value + 1) & 0xffff) in code_starts:
                    return 2
            elif isinstance(c, classification.Byte):
                e = expressions[b]
                if isinstance(e, expression.Unary) and e.generic_op() in ("<", ">"):
                    return 1
            return None

        if not (0 <= binary_addr <= 0xffff) or classifications[binary_addr] is None:
            return None
        start, c = owner(binary_addr)
        entry = binary_addr - (binary_addr - start) % 2 if isinstance(c, classification.Word) else binary_addr
        size = entry_size(entry)
        if size is None:
            return None
        first = entry
        while entry_size(first - size) == size:
            first -= size
        after = entry + size
        while entry_size(after) == size:
            after += size
        return first, after, size

    def _note_tables_running_into_data(self, uses):
        """Print a note for each table of addresses that's already marked
        (see _address_table_run()) that seems to be too long: one that the
        code reads a table of data from (with an index whose values are
        known, see _table_uses()) starting inside it, at an entry other than
        the first, and running on past its end, with more of that table past
        its end than in it, into bytes that aren't classified. E.g. basic4's
        control file marked 117 entries from &8826, where 'cmp l8909,x', with
        X 1 to 69, reads a table from &890a: the table of addresses has 114
        entries, and the other 3 traced data as code. (Most likely the
        control file guessed its size.)"""
        if not uses:
            return
        hex = config.get_assembler().hex
        classifications = session.current().classifications.classifications
        code_starts = set()
        for b in self.traced_entry_points:
            if b <= 0xffff:
                c = classifications[b]
                if c is not None and c is not classification.INSIDE_A_CLASSIFICATION and c.is_code(b):
                    code_starts.add(movemanager.b2r(BinaryAddr(b)))
        noted = set()
        for base in sorted(uses):
            table_uses = uses[base]
            values = sorted(set(v for use in table_uses for v in use[2]))
            start, end = base + values[0], base + values[-1]
            if end > 0xffff:
                continue
            start_binary, _ = movemanager.r2b(memorymanager.RuntimeAddr(start))
            if start_binary is None:
                continue
            run = self._address_table_run(start_binary, code_starts)
            if run is None:
                continue
            first, after, size = run
            inside = after - start_binary
            outside = (end - start + 1) - inside
            if (first in noted or start_binary == first or (start_binary - first) % size or outside <= inside
                    or after > 0xffff or classification.is_classified(after)):
                continue
            noted.add(first)
            binary_addr, reg = sorted(table_uses)[0][:2]
            marked = (after - first) // size
            entries = (start_binary - first) // size
            what = "table of addresses" if size == 2 else "table of address bytes"
            utils.note("{0}: the {1} marked from here may be too long: it has {2} entries, but the code reads {3} (its "
                       "{4} entry) to {5}, past its end, as a table of data (at {6}, with {7} {8} to {9}). If the table "
                       "ends at {3}, it has {10} entries.".format(
                           hex(movemanager.b2r(BinaryAddr(first))), what, marked, hex(start), utils.ordinal(entries + 1),
                           hex(end), hex(movemanager.b2r(BinaryAddr(binary_addr))), reg.upper(), values[0], values[-1], entries))

    def _size_data_tables(self):
        """Mark the tables of bytes that the code reads, writes or changes
        with 'table,x' or 'table,y' (or '(ptr),y', where the pointer in
        zero page is known), where the index's possible values are
        known (at least two of them, and at most
        MAX_DATA_TABLE_INDEX_VALUES): e.g. after 'ldy #31 : loop: lda
        sine_table,y : ... dey : bpl loop', the 32 bytes from sine_table. A
        table is the bytes from the least value the index can have to the
        greatest (all of them for each instruction with that operand), with
        a comment before it, e.g. 'A table of 32 bytes, indexed by Y (0 to
        31), read at $1234'. A pair of tables one byte apart whose index goes up
        in twos (e.g. 'lda table,x : ... lda table+1,x' after 'asl : tax')
        is a table of words. Only bytes that are loaded, aren't classified
        and don't have an expression are used: a table any of whose bytes
        is otherwise is left alone.

        The bytes of the tables (where tables overlap, together) are
        classified as bytes (or words), so that the bytes after a table
        start on a line of their own, and no string is found running into
        it or out of it (e.g. 'ON[' in a table of addresses' high bytes),
        except in a table with a run of at least four letters, digits or
        spaces (in the session's text encoding), with at least three letters,
        each word upper case, lower case or capitalised (e.g. 'PRINT ',
        'Library' or '0123456789ABCDEF', but not '3DUfw'), which is likely
        to be text: its runs of at least three printable characters are
        classified as strings, and the rest of it as bytes (so the table
        still ends where it ends). Each run
        of bytes is classified up to the next label, so a label in the
        middle of one (e.g. the start of another table) starts a new line.
        Returns the runtime addresses of the tables marked."""
        import textencoding
        memory_binary = session.current().memory.binary
        expressions = session.current().classifications.expressions
        labels = session.current().labels.labels
        hex = config.get_assembler().hex

        def free(runtime_addr):
            """The binary address of a byte that can be part of a table, or
            None."""
            if runtime_addr > 0xffff:
                return None
            binary_addr, _ = movemanager.r2b(memorymanager.RuntimeAddr(runtime_addr))
            if (binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr)
                    or classification.is_classified(binary_addr) or binary_addr in expressions):
                return None
            return binary_addr

        uses, pointer_uses = self._table_uses()
        self._note_tables_running_into_data(uses)

        def describe_values(values):
            """The values an index can have, as text, e.g. '0 to 7', '0 or
            2', '0 to 14 in twos', or '9 values from 1 to 200'."""
            n = len(values)
            if n > 2 and values == list(range(values[0], values[-1] + 1)):
                return "{0} to {1}".format(values[0], values[-1])
            if n <= 4:
                return ", ".join(str(v) for v in values[:-1]) + " or " + str(values[-1])
            step = values[1] - values[0]
            if values == list(range(values[0], values[-1] + 1, step)):
                return "{0} to {1} in {2}s".format(values[0], values[-1], {2: "two", 4: "four"}.get(step, step))
            missing = sorted(set(range(values[0], values[-1] + 1)) - set(values))
            if len(missing) <= 2:
                return "{0} to {1} except {2}".format(values[0], values[-1], " and ".join(str(v) for v in missing))
            return "{0} values from {1} to {2}".format(n, values[0], values[-1])

        def describe_index(table_uses):
            """The index registers and their values, e.g. 'X (0 to 7)', or
            'X (0 to 7) and Y (0 to 2)'."""
            regs = collections.OrderedDict()
            for binary_addr, reg, values, kind in sorted(table_uses, key=lambda u: u[1]):
                regs.setdefault(reg, set()).update(values)
            return utils.and_list("{0} ({1})".format(reg.upper(), describe_values(sorted(values))) for reg, values in regs.items())

        def describe_kinds(table_uses, part=""):
            """Where the instructions use a table, by how, e.g. 'read at
            $1234 and $1250, and written at $1300' (with 'part' after each
            how, e.g. 'the low bytes read at ...'). More than four places
            are given as the first three and how many others."""
            kinds = collections.OrderedDict()
            for binary_addr, reg, values, kind in sorted(table_uses, key=lambda u: ("read", "written", "changed").index(u[3])):
                kinds.setdefault(kind, []).append(binary_addr)
            parts = []
            for kind, binary_addrs in kinds.items():
                addrs = [hex(movemanager.b2r(BinaryAddr(b))) for b in sorted(set(binary_addrs))]
                if len(addrs) > 4:
                    addrs = addrs[:3] + ["{0} other places".format(len(addrs) - 3)]
                parts.append("{0}{1} at {2}".format(part, kind, utils.and_list(addrs)))
            # (With a comma before the last 'and', since each part can be a
            # list of its own)
            return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + ", and " + parts[-1]

        # The tables: (their bytes' binary addresses, words?, comment, the
        # runtime address of the operand that they're used with)
        tables = []
        done = set()
        for base in sorted(uses):
            if base in done:
                continue
            values = sorted(set(v for use in uses[base] for v in use[2]))
            # A table of words: the same index values for the low bytes at
            # base and the high bytes at base+1, going up in twos from 0
            high_uses = uses.get(base + 1)
            if (high_uses and len(set(tuple(u[2]) for u in uses[base] + high_uses)) == 1 and values[0] == 0
                    and values == list(range(0, values[-1] + 1, 2))):
                n = len(values)
                binary_addrs = [free(base + i) for i in range(2 * n)]
                if None not in binary_addrs:
                    text = "A table of {0} words, indexed by {1}, {2}, and {3}".format(
                        n, describe_index(uses[base] + high_uses), describe_kinds(uses[base], "the low bytes "), describe_kinds(high_uses, "the high bytes "))
                    tables.append((binary_addrs, True, text, base))
                    done.update((base, base + 1))
                    continue
            binary_addrs = [free(base + i) for i in range(values[0], values[-1] + 1)]
            if None in binary_addrs:
                continue
            n = len(binary_addrs)
            tables.append((binary_addrs, False, "A table of {0} bytes, indexed by {1}, {2}".format(n, describe_index(uses[base]), describe_kinds(uses[base])), base))

        # Say what each table is before it, and classify their bytes (where
        # tables overlap, together): the tables of words as words (unless
        # one overlaps another), then the rest as bytes, apart from text
        encoding = textencoding.current()

        def alphanumeric(byte):
            """The byte's character in the session's text encoding, if it's a
            letter, a digit or a space, otherwise None."""
            c = encoding.char(byte)
            return c if c is not None and len(c) == 1 and (c.isalnum() or c == " ") else None

        def word_case(word):
            """Whether a word's letters are all upper case, all lower case,
            or upper case then lower case (e.g. 'Library')."""
            return word.isupper() or word.islower() or (word[0].isupper() and word[1:].islower())

        def has_text(table_bytes):
            """Whether the bytes have a run of at least four letters, digits
            or spaces, with at least three letters, each word of which is
            upper case, lower case, or capitalised: e.g. 'PRINT ' or
            'Library', but not '3DUfw'."""
            text = "".join(alphanumeric(b) or "\0" for b in table_bytes)
            for run in text.split("\0"):
                words = "".join(c if c.isalpha() else " " for c in run).split()
                if len(run) >= 4 and sum(len(w) for w in words) >= 3 and all(word_case(w) for w in words):
                    return True
            return False

        def is_label(binary_addr):
            label = labels.get(movemanager.b2r(BinaryAddr(binary_addr)))
            return label is not None and not label.is_only_an_expression()

        byte_addrs = set()
        word_tables = []
        text_tables = []
        # (The runtime addresses of the tables marked, returned)
        marked = set()
        for binary_addrs, words, text, base in tables:
            disassembly.comment_binary(binary_addrs[0], text, align=Align.BEFORE_LABEL, auto_generated=True)
            marked.add(base)
            # A table used through a pointer has a label where the pointer
            # points, and the immediate loads of the pointer (where they're
            # found) are written as the label's low and high bytes, e.g.
            # 'lda #<table'
            for use_binary_addr, ptr in pointer_uses.get(base, ()):
                if not self.name_pointer_loads(use_binary_addr, ptr, base):
                    disassembly.get_label(base, use_binary_addr, binary_addr_type=BinaryAddrType.BINARY_ADDR_IS_AT_LABEL_USAGE)
            if words:
                word_tables.append(binary_addrs)
                continue
            if has_text([memory_binary[b] for b in binary_addrs]):
                text_tables.append(binary_addrs)
                continue
            byte_addrs.update(binary_addrs)
        word_addrs = set()
        for binary_addrs in word_tables:
            # (A label inside a word, e.g. from 'lda table+1,x', is written
            # as an expression, e.g. 'l1235 = l1234+1')
            if word_addrs.isdisjoint(binary_addrs):
                classification.add_classification(binary_addrs[0], classification.Word(len(binary_addrs)))
                word_addrs.update(binary_addrs)
            else:
                byte_addrs.update(binary_addrs)
        byte_addrs -= word_addrs
        # (Each run of bytes up to the next label, or the start of another
        # table, which may get its label later, e.g. on the Z80, from the
        # 'ld rr,nn' that loads its address)
        table_starts = set(binary_addrs[0] for binary_addrs, _, _, _ in tables)
        run_start = None
        previous = None
        for b in sorted(byte_addrs):
            if run_start is not None and (b != previous + 1 or is_label(b) or b in table_starts):
                classification.add_classification(run_start, classification.Byte(previous + 1 - run_start))
                run_start = None
            if run_start is None:
                run_start = b
            previous = b
        if run_start is not None:
            classification.add_classification(run_start, classification.Byte(previous + 1 - run_start))

        # The text tables' bytes that aren't in another table: each run up
        # to the next label, with its runs of at least three printable
        # characters as strings, and the rest as bytes
        printable = encoding.chars
        for binary_addrs in text_tables:
            # (Runs of the bytes that aren't classified yet, each up to the
            # next label)
            runs = []
            for b in binary_addrs:
                if classification.is_classified(b):
                    continue
                if runs and b == runs[-1][-1] + 1 and not is_label(b) and b not in table_starts:
                    runs[-1].append(b)
                else:
                    runs.append([b])
            for run in runs:
                # (Its pieces: the runs of at least three printable
                # characters, and the bytes between them)
                pieces = []
                for b in run:
                    is_text = memory_binary[b] in printable
                    if pieces and pieces[-1][0] == is_text:
                        pieces[-1][1].append(b)
                    else:
                        pieces.append((is_text, [b]))
                merged = []
                for is_text, piece in pieces:
                    is_text = is_text and len(piece) >= 3
                    if merged and not is_text and not merged[-1][0]:
                        merged[-1][1].extend(piece)
                    else:
                        merged.append((is_text, list(piece)))
                for is_text, piece in merged:
                    if is_text:
                        classification.string_binary(BinaryAddr(piece[0]), len(piece))
                        classification.get_classification(piece[0]).auto_generated = True
                    else:
                        classification.add_classification(piece[0], classification.Byte(len(piece)))
        return marked

    def opcode_at(self, binary_addr):
        """The opcode at binary_addr (from 'opcodes'), or None if there isn't
        one. (The Z80's has prefixes to look at.)"""
        return self.opcodes.get(session.current().memory.binary[binary_addr])

    def memory_regions(self):
        """Regions of memory the CPU defines, as for
        disassembly.add_memory_region(): (start, end, name), 'end' exclusive."""
        return []

    def disassemble_instruction(self, binary_addr):
        """
        Trace the instruction at binary_addr, returning what to trace next.

        Finds the opcode (opcode_at()), classifies the instruction as code
        and records the addresses it refers to (the opcode's
        update_references()), then asks the opcode object where the code
        goes next (its disassemble()). This is all done in the
        instruction's own move, so that runtime addresses are looked up
        there first.

        Returns a list of binary addresses: the first is the next instruction
        (or None if the code doesn't run on to it, e.g. after a return or a
        jump), and any others are the targets of a jump, call or branch.
        Returns [None] if there's no instruction here: an unknown opcode, the
        top of memory, or the end of the loaded data part way through the
        instruction.

        If any of the instruction's bytes are already classified (e.g. as
        data, or as part of another instruction), it isn't classified (and
        its references aren't recorded): it's shown in a comment there
        instead, and tracing carries on from it.
        """

        memory_binary = session.current().memory.binary
        assert isinstance(binary_addr, memorymanager.BinaryAddr)

        # Tracing stops at the top of memory (rather than wrapping round to
        # $0000), as it does at the end of the loaded data
        if binary_addr >= 0x10000:
            return [None]
        opcode = self.opcode_at(binary_addr)
        if opcode is None:
            return [None]
        # (An instruction that would run past the top of memory isn't one)
        if binary_addr + opcode.length() > 0x10000:
            return [None]

        with session.current().moves.move_id_for_binary_addr[binary_addr] as move_id:
            binary_loc = BinaryLocation(binary_addr, move_id)

            # If we hit something that's already classified, we can't/don't
            # re-classify it but that doesn't mean we can't continue to
            # trace until something breaks the control flow.
            if classification.is_classified(binary_addr, 1 + opcode.operand_length):
                # Show the instruction in a comment. (It's formatted when it's
                # output, once its labels are named.)
                disassembly.add_annotation(binary_loc, OverlappingInstruction(binary_loc, opcode.length(), opcode.instruction(binary_addr)))
            else:
                # Check if we run out of binary within this instruction
                if not memorymanager.is_data_loaded_at_binary_addr(binary_addr, 1 + opcode.operand_length):
                    # Mark the final partial instruction as being data, not
                    # code. (This classifies the opcode byte as a byte of
                    # data, if the byte after it is loaded. The bytes left
                    # unclassified become data at the end anyway: see
                    # classification.classify_leftovers().)
                    if memory_binary[binary_addr + 1] is not None:
                        classification.add_classification(binary_addr, classification.Byte(1))
                    return [None]

                # Classify the address as code
                classification.add_classification(binary_addr, opcode)
                opcode.update_references(binary_loc)

            # Call the opcode routine to work out the list of next addresses to disassmble
            result = opcode.disassemble(binary_loc)
            return result

    def jump_target(self, target_runtime_addr, binary_loc, *, prefer_own_move=False):
        """The binary address to trace for a jump, call or branch to
        target_runtime_addr from the instruction at binary_loc, as a list
        (empty if there isn't one).

        With 'prefer_own_move' (for a branch), the target is in the
        instruction's own move if that move has the address and data is
        loaded there. Otherwise it's in the one move that puts code there, if
        there's only one (e.g. a jump from the main code to code that's
        copied elsewhere to run), or else in the instruction's own move
        anyway. If more than one move puts code there (e.g. several banks of
        code that all run at $8000), and the instruction isn't in one of
        them, which one it reaches isn't known: it isn't traced from here,
        with a warning (unless the address is an entry point in each of
        those moves, e.g. from entry() in a 'with' block for each, so that
        the control file has traced them all itself)."""
        own_binary_addr = None
        if prefer_own_move:
            own_binary_addr, _ = movemanager.r2b(target_runtime_addr, binary_loc.move_id)
            if own_binary_addr is not None and memorymanager.is_data_loaded_at_binary_addr(own_binary_addr, 1):
                return [own_binary_addr]
        binary_addr, _ = movemanager.r2b(target_runtime_addr)
        if binary_addr is not None and (own_binary_addr is None or memorymanager.is_data_loaded_at_binary_addr(binary_addr, 1)):
            return [binary_addr]
        if own_binary_addr is not None:
            return [own_binary_addr]
        h = config.get_assembler().hex
        move_ids = sorted(movemanager.move_ids_for_runtime_addr(target_runtime_addr))
        if all(movemanager.r2b(target_runtime_addr, move_id)[0] in self.explicit_entry_points for move_id in move_ids):
            # (The control file traces the code there in each move itself)
            return []
        utils.warn("{0}: the jump or call to {1} isn't traced, since more than one move puts code there (moves {2}): trace the right one with entry() in a 'with' block for its move".format(
            h(movemanager.b2r(binary_loc.binary_addr)), h(target_runtime_addr), utils.and_list([str(m) for m in move_ids])))
        return []

    def add_entry(self, binary_addr, runtime_addr, move_id, name, *, explicit=False, from_trace=False):
        """Add a code entry point: the code at binary_addr is traced the next
        time trace_entry_points() runs, and gets a label in move_id, named
        'name' (or an auto-generated name, if it's None).

        `explicit` is True for an entry point given by the user (e.g. via
        entry()), rather than one found by tracing. Its label is then named
        as a subroutine's ('sub_...'), and code is taken to come there from
        elsewhere (e.g. it ends a straight run: see
        Cpu6502.straight_runs()).

        `from_trace` is True for the target of a jump, call or branch found
        by tracing (see trace_entry_points()); otherwise it's a root entry
        point (see root_entry_points).

        (The label's runtime address is worked out from binary_addr: the
        runtime_addr given is only checked not to be a binary address.)"""

        assert not isinstance(binary_addr, memorymanager.RuntimeAddr)
        assert not isinstance(runtime_addr, memorymanager.BinaryAddr)
        self.entry_points.append(binary_addr)
        if explicit:
            self.explicit_entry_points.add(binary_addr)
        if not from_trace:
            self.root_entry_points.add(binary_addr)
        runtime_addr = movemanager.b2r(binary_addr)
        disassembly.add_label(runtime_addr, name, move_id, is_autogenerated=False)

    # The most times the code is traced again from the entry points found
    # from what it does (see trace())
    MAX_EFFECT_PASSES = 20

    def calculate_cpu_states(self):
        """Calculate what we know about the CPU state after each instruction
        (in cpu_states).

        This goes through the code in binary address order, passing one
        CpuState from each instruction to the next, and each instruction's
        update_cpu_state() changes it for what that instruction does. So the
        state after an instruction is worked out from the code before it in
        memory: it's up to the instruction to forget what may not be true,
        e.g. at a label (since code can jump there from elsewhere) or after
        a jump. Anything that isn't code (data) starts a new, empty
        state."""
        binary_addr = 0
        state = self.CpuState()
        # (Only the loaded data can be classified, so just loop over that)
        for range_start, range_end in memorymanager.loaded_ranges():
            binary_addr = max(binary_addr, range_start)
            while binary_addr < range_end:
                c = classification.get_classification(binary_addr)
                if c is not None:
                    if c.is_code(binary_addr):
                        c.update_cpu_state(binary_addr, state)
                        # (Use the state's own copy() if it has one, since copy.deepcopy() is slow)
                        self.cpu_states[binary_addr] = state.copy() if hasattr(state, "copy") else copy.deepcopy(state)
                    else:
                        state = self.CpuState()
                    binary_addr += c.length()
                else:
                    binary_addr += 1

    def drop_traced_data(self):
        """Take back the classification of code that tracing found but that
        turns out to be data, once the CPU states are known, and return
        whether any was (so the states are worked out again). (Nothing here:
        see Cpu6502.drop_traced_data().)"""
        return False

    def drop_overlaps_after_always_branches(self):
        """Take back the comments for overlapping instructions that tracing
        found only by running on past a branch that's always taken, once the
        CPU states are known. (Nothing here: see
        Cpu6502.drop_overlaps_after_always_branches().)"""
        pass

    def find_entry_points_from_effects(self):
        """Find entry points from what the code does, using the CPU states
        (e.g. the address stored to a vector), adding them with add_entry().
        Called by trace() once the CPU states are known, and again after each
        time the entry points it adds have been traced. (None by default.)"""
        pass

    def analyse_code(self, *, calculate_states=True):
        """Calculates what we know about the CPU state for each instruction
        (unless calculate_states is False, when it's already known) then
        runs code analysis: each of code_analysis_fns, then the session's
        analysis hooks (trace.analysis_hooks). e.g. We look to see if we set
        a register with an immediate mode constant before a subroutine call
        so that we can give that constant a proper symbol name."""

        if calculate_states:
            self.calculate_cpu_states()

        # Call each of the code analysis functions, then the session's (e.g.
        # from acorn.py, which may be set up before the CPU is chosen), then
        # add the notes that subroutine() gives that they haven't
        self.declared_notes_done = set()
        for f in self.code_analysis_fns:
            f()
        for f in session.current().trace.analysis_hooks:
            f()
        self.comment_declared_notes()

    def comment_declared_notes(self):
        """For each subroutine in the binary whose subroutine() gives its
        registers on entry or exit (on_entry or on_exit), its notes after its
        label, indented, as py8dis's own notes are (see
        commands.declared_note_sections()): 'On Entry:', then 'On Exit:'.
        Not for one whose notes the CPU has made with them already (see
        Cpu6502.comment_subroutine_notes(), which adds it to
        declared_notes_done). For a subroutine given more than once, the
        last is used, as for the notes."""
        import commands
        declared = {}
        for subroutine in session.current().trace.subroutines_list:
            declared[subroutine.runtime_addr] = subroutine
        for runtime_addr, subroutine in declared.items():
            if runtime_addr in self.declared_notes_done or not (subroutine.on_entry or subroutine.on_exit):
                continue
            binary_addr, move_id = movemanager.r2b(runtime_addr, subroutine.move_id)
            if binary_addr is None or not memorymanager.is_data_loaded_at_binary_addr(binary_addr):
                continue
            text = "\n".join(section for section in commands.declared_note_sections(subroutine) if section is not None)
            binary_loc = movemanager.BinaryLocation(memorymanager.BinaryAddr(binary_addr), move_id)
            disassembly.comment_binary(binary_loc, text, word_wrap=False, indent=1, align=Align.AFTER_LABEL, auto_generated=True, priority=-1)
            self.declared_notes_done.add(runtime_addr)

    def trace(self):
        """Trace all the code from the entry points, then analyse it (called
        by go()).

        This traces from the entry points given, then from those that the
        snippets find, then (repeatedly) from those found from what the code
        does. Then it takes back any code that turns out to be data (see
        drop_traced_data()), and the comments for overlapping instructions
        found only by running on past a branch that's always taken (see
        drop_overlaps_after_always_branches()). Then it records which labels
        each instruction
        refers to
        (generate_references()), works out the comments and names from what
        the code does (analyse_code() and the snippets' post-trace
        functions), and sets trace_done."""

        # First trace from the entry points given so far
        self.trace_entry_points()

        # We have a number of regular expressions that represent common segments
        # of code and/or data. If we find a match, we can mark code as an
        # entry() point for tracing. (This is done once the code found so far
        # has been traced, so that a match that starts in the middle of an
        # instruction can be ignored: see snippethelper.SnippetRejected. Each
        # match's entry points are traced before the next match is looked at.)
        self.pre_trace_with_regex()
        self.trace_entry_points()

        # Then the entry points found from what the code does, which needs
        # the CPU states. Tracing them can find more code, and add labels,
        # which change the CPU states (a label loses what's known), so this
        # is repeated until no more are found.
        for _ in range(self.MAX_EFFECT_PASSES):
            self.calculate_cpu_states()
            self.find_entry_points_from_effects()
            if len(self.entry_points) == 0:
                break
            self.trace_entry_points()
        else:
            utils.warn("tracing found new entry points from what the code does {0} times, and stopped there".format(self.MAX_EFFECT_PASSES))
            self.calculate_cpu_states()

        # Code that was traced only by running on past a branch that's always
        # taken, into what the code reads as data, is data after all (see
        # drop_traced_data())
        while self.drop_traced_data():
            self.calculate_cpu_states()
        self.drop_overlaps_after_always_branches()

        # Generate all the references
        self.generate_references()

        # Analyse the code to add commentary (the CPU states are already known)
        self.analyse_code(calculate_states=False)
        
        # Now we have traced and analysed the code we can again look for regex matches
        # and comment in more detail: knowing the state of the registers at
        # each instruction (cpu_states) can tell us for example how many times
        # we execute a loop.
        self.post_trace_with_regex()

        # We defer final label name generating (using LazyString) until tracing
        # is complete, since e.g. part way through tracing we may not have
        # identified any code at address X and that can affect the label name
        # used for address X.
        self.trace_done = True


    def trace_entry_points(self):
        """Trace the code from each entry point in 'entry_points', and the
        entry points found by doing so, until there are none left.

        Each address is traced once (see traced_entry_points), as a queue:
        the addresses each instruction leads to are added to the end of the
        list. The target of a jump, call or branch gets a label (with
        add_entry()), but the next instruction doesn't."""

        # As each instruction is processed, the next possible instructions
        # are added to the 'entry_points' list. The first of these will be
        # the following instruction (if there is one; it might be None).
        while len(self.entry_points) > 0:
            entry_point = self.entry_points.pop(0)
            if entry_point not in self.traced_entry_points:
                self.traced_entry_points.add(entry_point)
                new_entry_points = self.disassemble_instruction(entry_point)

                # The first element of new_entry_points is the implicit
                # next instruction (if there is one; it might be None)
                # which is handled slightly differently, as it *isn't*
                # automatically assigned a label (but still gets added
                # to the 'entry_points' list).
                assert len(new_entry_points) >= 1
                implied_entry_point = new_entry_points.pop(0)
                if implied_entry_point is not None:
                    self.entry_points.append(implied_entry_point)

                for new_entry_point in new_entry_points:
                    move_id = session.current().moves.move_id_for_binary_addr[new_entry_point]
                    runtime_addr = movemanager.b2r(new_entry_point)
                    self.add_entry(new_entry_point, runtime_addr, move_id=move_id, name=None, from_trace=True)

    def generate_references(self):
        """Generate references from the label data, as
        trace.references: {the binary location referred to: [the binary
        locations of the instructions that refer to it]}.

        A label holds the binary location of each instruction that refers to
        its runtime address (see each opcode's update_references()). Here
        each of those is matched to the binary location it reaches: the
        copy of the address in the instruction's own move, if that move has
        it, and otherwise a default for the label. The default is the copy
        in the label's first relevant move (or, if it has none, the one
        move with the address); failing that, the copy in the lowest
        numbered move that an instruction referring to it is in; and
        failing that, the one move with the address."""

        # DEBUG
        #for runtime_addr, label in session.current().labels.labels.items():
        #    utils.debug("label {0} at runtime_addr: {1} has references: {2}".format(label.all_names(), hex(runtime_addr), [hex(x.binary_addr) for x in label.references]))

        memory_binary = session.current().memory.binary
        session.current().trace.references = collections.defaultdict(list)

        def reached_in_move(runtime_addr, ref_binary_loc):
            """If the runtime address is in the same move as the referring
            instruction, and the binary data there is loaded and belongs to
            that move, return the binary address, otherwise None. (Also None
            for a jump, call or branch into the middle of an instruction:
            see below.)"""

            move_id = ref_binary_loc.move_id
            md = session.current().moves.move_definitions[move_id]
            if not md.is_in_move_dest(runtime_addr, include_end_address=False):
                return None
            binary_addr = md.convert_runtime_to_binary_addr(runtime_addr)
            if memory_binary[binary_addr] is None:
                return None
            if session.current().moves.move_id_for_binary_addr[binary_addr] != move_id:
                return None

            # A jump, call or branch into the middle of an instruction in its
            # own move is more likely to be reaching a different move's code
            # at that address (unlike a data reference, e.g. self modifying
            # code changing an operand).
            if classification.get_classification(binary_addr) is classification.INSIDE_A_CLASSIFICATION:
                ref = classification.get_classification(ref_binary_loc.binary_addr)
                if getattr(ref, "could_be_call_to_subroutine", lambda: False)():
                    return None
            return binary_addr

        for runtime_addr, label in session.current().labels.labels.items():
            if not label.references:
                continue

            # The location to use when a reference doesn't tell us where it goes
            label_move_id = label.relevant_active_move_ids[0] if label.relevant_active_move_ids else None
            default_binary_addr, default_move_id = movemanager.r2b(runtime_addr, label_move_id)
            if default_binary_addr is None:
                # get the first of the possible move_ids suggested by the references and try that
                best_guess_move_id = next(iter(sorted([ref_binary_loc.move_id for ref_binary_loc in label.references])), None)
                default_binary_addr, default_move_id = movemanager.r2b(runtime_addr, best_guess_move_id)
                if default_binary_addr is None:
                    default_binary_addr, default_move_id = movemanager.r2b(runtime_addr, None)

            for ref_binary_loc in label.references:
                # Code refers to the copy of the runtime address in its own
                # move, if there is one (e.g. where several moves put code at
                # the same runtime address, a branch goes to the code in the
                # same move as the branch).
                binary_addr = reached_in_move(runtime_addr, ref_binary_loc)
                if binary_addr is not None:
                    move_id = ref_binary_loc.move_id
                else:
                    binary_addr, move_id = default_binary_addr, default_move_id

                if binary_addr is not None:
                    session.current().trace.references[BinaryLocation(binary_addr, move_id)].append(ref_binary_loc)

        # DEBUG
        #for runtime_addr, label in session.current().labels.labels.items():
        #    utils.debug("label {0} at runtime_addr: {1} has references: {2}".format(label.all_names(), hex(runtime_addr), [hex(x.binary_addr) for x in label.references]))

    def format_runtime_location(self, runtime_addr, move_id):
        """A runtime address in hex, for a 'referenced by' comment, with the
        move ID after it in brackets if it isn't the base move, e.g.
        '$0902[1]'."""
        result = config.get_assembler().hex4(runtime_addr)
        if move_id != movemanager.BASE_MOVE_ID:
            result += "[{0}]".format(move_id)
        return result

    def format_binary_location(self, binary_loc):
        """The binary address of binary_loc in hex, for the start of a
        'referenced by' comment."""
        return config.get_assembler().hex4(binary_loc.binary_addr)

    def add_references_comments(self):
        """Add comments showing the references (from
        generate_references()): before each location that's referred to,
        e.g. '$2002 referenced 2 times by $200b, $2010', with the binary
        address referred to and the runtime addresses of the instructions
        that refer to it. (Called by go() if config.get_label_references().)"""

        for binary_loc, ref_binary_locs in session.current().trace.references.items():
            count = utils.count_with_units(len(ref_binary_locs), "time", "times")
            address_list = ", ".join(sorted(self.format_runtime_location(movemanager.b2r(ref_binary_loc.binary_addr), ref_binary_loc.move_id) for ref_binary_loc in ref_binary_locs))
            comment = "{0} referenced {1} by {2}".format(self.format_binary_location(binary_loc), count, address_list)

            disassembly.comment_binary(binary_loc, comment, word_wrap=False, align=Align.BEFORE_LABEL, auto_generated=True)

    def add_reference_frequency_table(self):
        """Output a frequency table of label references: the lines of
        comments for the end of the output, listing each name of each label
        that's referred to, with the number of references to its address,
        most first (and then by name). Empty if nothing is referred to."""

        if len(session.current().trace.references) == 0:
            return []
        result = [""]

        comment = config.get_assembler().comment_prefix()
        result.append("%s Label references by decreasing frequency:" % comment)

        frequency_table = collections.defaultdict(int)

        longest_label_length = 0
        for runtime_addr, label in session.current().labels.labels.items():
            if label.references:
                for move_id, names in label.all_names_by_move_id().items():
                    for name in names:
                        longest_label_length = max(longest_label_length, len(name))
                        frequency_table[name] += len(label.references)

        frequency_table = sorted(frequency_table.items(), key=lambda x: (-x[1], x[0]))
        for name, count in frequency_table:
            if count > 0:
                result.append("%s     %-*s %3d" % (comment, longest_label_length+1, name + ":", count))

        return result

    def label_maker(self, d):
        """Change the label name suggested in 'd' (a LabelMakingData: see
        disassembly.suggest_label_name()), if this CPU names some labels its
        own way, e.g. 'return_1' for a return instruction. Called for each
        label name chosen, before the user's label maker hook. (Does nothing
        by default.)"""
        pass

    #
    # Regex style analysis
    #
    def pre_trace_with_regex(self):
        """Run the snippets' pre-trace functions, which can add entry points
        (see Cpu6502.pre_trace_with_regex()). Called by trace() once the
        entry points given have been traced."""
        # Do nothing by default
        pass

    def post_trace_with_regex(self):
        """Run the snippets' post-trace functions, which can add comments and
        expressions using the CPU states (see
        Cpu6502.post_trace_with_regex()). Called by trace() at the end."""
        # Do nothing by default
        pass

