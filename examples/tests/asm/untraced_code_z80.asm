; Z80 code that nothing traced reaches (November 2026), for the warning test
; untraced_code_z80 (see its control file). Assemble with:
; z88dk-z80asm -mz80 -b -o../orig/untraced_code_z80.orig untraced_code_z80.asm
;
; (It isn't meant to do anything useful when run.)

flag = $9000

    ORG $8000

start:
    ld a,'*'
    call print
    ret

print:
    ld (flag),a
    ret

; Code that nothing traced reaches (as if from a table the control file
; doesn't mark): it calls print, a subroutine the code calls, twice
untraced:
    call print
    ld b,2
    call print
    dec b
    ret
