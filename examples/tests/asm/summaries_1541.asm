; A BRK in 1541 drive code (November 2026), for summaries_1541 (see its
; control file, which uses commodore.drive1541()): the drive's interrupt
; routine doesn't look for BRK, so a BRK returns two bytes on (the byte
; after it is skipped), with the registers and flags as they were. So the
; code after it is traced, and what's known after a call to a subroutine
; with a BRK in it is known. Assemble with:
;
;   acme -o ../orig/summaries_1541.orig summaries_1541.asm
;
; (It isn't meant to do anything useful when run.)

    * = $0500

start
    ; with_brk doesn't change X, so after the call X is still 3
    ldx #3
    jsr with_brk
    stx $10                 ; X=3
    rts

with_brk
    lda #1
    brk
    !byte $ea               ; (skipped)
    sta $11                 ; A=1
    rts
