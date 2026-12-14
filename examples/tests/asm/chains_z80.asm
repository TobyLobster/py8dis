; Z80 chains of compares and loops that call subroutines (December 2026),
; for chains_z80 (see its control file), with spectrum.spectrum48(), whose
; RST $10 prints the character in A. Each is called with A from memory, so
; that what one leaves in A isn't known to the next.
; Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/chains_z80.orig chains_z80.asm

    ORG $8000

start:
    ld a,(store)
    call chain
    ld a,(store)
    call same_place
    ld a,(store)
    call ladder
    ld a,(store)
    call chosen
    ld a,(store)
    call too_short
    ld a,(store)
    call return_otherwise
    ld a,(store)
    call saves_b
    ld a,(store)
    call spaces
    ld a,(store)
    call with_a
    ld a,(store)
    call two_calls
    ld a,(store)
    call not_saved
    ret

; (Where the chains go)
one:
    ld a,1
    ret

two:
    ld a,2
    ret

other:
    ld a,3
    ret

consonant:
    ld a,4
    ret

done:
    ret

; 1. 'If A is 1 go to one, if 2 go to two, if 3 return, otherwise go to
; other' (JR Z, JP Z and RET Z, then a JP)
chain:
    cp 1
    jr z,one
    cp 2
    jp z,two
    cp 3
    ret z
    jp other

; 2. 'If A is $61, $65 or $69 go to vowel, otherwise go to consonant': the
; values going to the same place said together, the last a JR NZ
same_place:
    cp $61
    jr z,vowel
    cp $65
    jr z,vowel
    cp $69
    jr nz,consonant
vowel:
    inc hl
    ret

; 3. A ladder, each case's code inline, ending with a JP or RET: 'If A is 1
; go to ..., if 2 go to ..., if 3 go to ..., otherwise go to other' (labels
; made for the cases)
ladder:
    cp 1
    jr nz,ladder_2
    ld hl,0
    jp done
ladder_2:
    cp 2
    jr nz,ladder_3
    ld hl,1
    ret
ladder_3:
    cp 3
    jp nz,other
    ld hl,2
    jp done

; 4. Only setting A: 'Set A to $15 if A is 1, $2a if 2 or 3, $3f otherwise,
; then return'
chosen:
    cp 1
    jr z,chosen_1
    cp 2
    jr z,chosen_2
    cp 3
    jr z,chosen_2
    ld a,$3f
    ret
chosen_1:
    ld a,$15
    ret
chosen_2:
    ld a,$2a
    ret

; 5. Only two compares: no comment
too_short:
    cp 1
    jr z,one
    cp 2
    jr z,two
    ret

; 6. Ending with RET NZ: 'If A is 1 go to one, if 2 go to two, if 3 go on,
; otherwise return'
return_otherwise:
    cp 1
    jr z,one
    cp 2
    jr z,two
    cp 3
    ret nz
    ld a,0
    ret

; 7. 'Call changes_b 8 times': B saved round the call
saves_b:
    ld b,8
saves_b_loop:
    push bc
    call changes_b
    pop bc
    djnz saves_b_loop
    ret

; 8. 'Print B spaces (0 for 256)': B not known, so the print loops can't
; say what it prints, but each time round prints a space
spaces:
    ld b,a
spaces_loop:
    push bc
    ld a,$20
    rst $10
    pop bc
    djnz spaces_loop
    ret

; 9. 'Call keeps_b B times, with A = 7': A from before the loop, which the
; subroutine reads and leaves alone; B isn't 0
with_a:
    and a
    ret z
    ld b,a
    ld a,7
with_a_loop:
    call keeps_b
    djnz with_a_loop
    ret

; 10. 'Call keeps_b then keeps_b_2, 3 times'
two_calls:
    ld b,3
two_calls_loop:
    call keeps_b
    call keeps_b_2
    djnz two_calls_loop
    ret

; 11. Not commented: a subroutine that changes B, not saved round it
not_saved:
    ld b,4
not_saved_loop:
    call changes_b
    djnz not_saved_loop
    ret

changes_b:
    ld b,0
    ret

keeps_b:
    ld (store),a
    ret

keeps_b_2:
    ld hl,store
    inc (hl)
    ret


store:
    db 0
