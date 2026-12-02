; Polling loops on the Z80 (December 2026), for polling_loops_z80 (see its
; control file): loops that read a byte from memory or a port until
; something about it changes, which py8dis comments with what they wait for.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/polling_loops_z80.orig polling_loops_z80.asm

flag = $9000                        ; (not loaded: what's there isn't known)
timer = $9001
counter = $9002

    ORG $8000

start:
    call printer
    call any_key
    call space
    call flag_set
    call bit_set
    call changes
    call at_least
    ret

; 1. Bit 0 of port $fb set (the Spectrum's printer is ready)
printer:
    in a,($fb)
    rra
    jr nc,printer
    ret

; 2. Any of bits 0 to 4 of port $fe clear (a key is pressed)
any_key:
    xor a
any_key_loop:
    in a,($fe)
    and $1f
    cp $1f
    jr z,any_key_loop
    ret

; 3. Bit 0 of port $7ffe clear (SPACE is pressed), with IN r,(C)
space:
    ld bc,$7ffe
space_loop:
    in a,(c)
    rra
    jr c,space_loop
    ret

; 4. flag isn't 0
flag_set:
    ld a,(flag)
    or a
    jr z,flag_set
    ret

; 5. Bit 7 of flag set, through HL
bit_set:
    ld hl,flag
bit_set_loop:
    bit 7,(hl)
    jr z,bit_set_loop
    ret

; 6. timer changes: A was loaded from it just before
changes:
    ld hl,timer
    ld a,(hl)
changes_loop:
    cp (hl)
    jr z,changes_loop
    ret

; 7. counter is 50 or more
at_least:
    ld a,(counter)
    cp 50
    jr c,at_least
    ret
