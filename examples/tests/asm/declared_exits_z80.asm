; What Z80 subroutines that py8dis can't follow leave behind, as their
; subroutine() declares it (November 2026), for declared_exits_z80 (see its
; control file): two routines outside the binary, one declared to preserve
; BC and DE and leave A 0 and the carry clear, and one to leave HL $4000,
; the zero flag set and HL' $1234; and one in the binary declared to leave
; A 5. Assemble with:
;
;   z88dk-z80asm -mz80 -b -o../orig/declared_exits_z80.orig declared_exits_z80.asm
;
; (It isn't meant to do anything useful when run.)

outside = $9000
outside2 = $9010

    ORG $8000

start:
    ; 1. BC and DE are preserved, and A is 0 and the carry clear after it,
    ;    but HL isn't known
    ld bc,$1234
    ld de,$5678
    ld hl,$9abc
    call outside
    ld ($7000),bc
    ld ($7002),de
    ld ($7004),hl
    ld ($7006),a
    jr c,never

    ; 2. HL is $4000 and the zero flag set after it (so the JR Z is always
    ;    taken), and HL' is $1234
    call outside2
    ld (hl),a
    exx
    ld ($7008),hl
    exx
    jr z,done
never:
    ld a,1
done:
    ; 3. A subroutine in the binary, which py8dis follows, but whose
    ;    subroutine() declares it leaves A 5: so A is 5 after the call
    call inside
    ld ($700a),a
    ret

inside:
    ld a,($9100)
    ret
