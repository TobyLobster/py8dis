; Polling loops (December 2026), for polling_loops (see its control file):
; loops that read a byte until something about it changes, which py8dis
; comments with what they wait for.
; Assemble with: acme -o ../orig/polling_loops.orig polling_loops.asm

status = $fe60                      ; (hardware: what's there isn't known)
timer = $70
copy = $71

    * = $2000

start
    jsr bit_bvc
    jsr bit_bpl
    jsr lda_bmi
    jsr lda_bne
    jsr lda_beq
    jsr bit_mask
    jsr and_beq
    jsr and_bne
    jsr cmp_value
    jsr cmp_bcc
    jsr ror_bcc
    jsr changes
    jsr cpx_unknown
    jsr cpx_known
    jsr not_polling
    rts

; 1. Bit 6 set
bit_bvc
    bit status
    bvc bit_bvc
    rts

; 2. Bit 7 set
bit_bpl
    bit status
    bpl bit_bpl
    rts

; 3. Bit 7 clear (running on into the loop, so the comment is indented)
lda_bmi
    nop
lda_bmi_loop
    lda status
    bmi lda_bmi_loop
    rts

; 4. 0
lda_bne
    lda status
    bne lda_bne
    rts

; 5. Not 0
lda_beq
    lda status
    beq lda_beq
    rts

; 6. Bit 4 set: BIT with A known to be $10
bit_mask
    lda #$10
bit_mask_loop
    bit status
    beq bit_mask_loop
    rts

; 7. Any of bits 5 and 6 set
and_beq
    lda status
    and #$60
    beq and_beq
    rts

; 8. Bits 5 and 6 clear
and_bne
    lda status
    and #$60
    bne and_bne
    rts

; 9. 3
cmp_value
    lda status
    cmp #3
    bne cmp_value
    rts

; 10. $10 or more
cmp_bcc
    lda status
    cmp #$10
    bcc cmp_bcc
    rts

; 11. Bit 0 set, rotated into the carry
ror_bcc
    lda status
    ror
    bcc ror_bcc
    rts

; 12. The timer changes: A was loaded from it just before
changes
    lda timer
changes_loop
    cmp timer
    beq changes_loop
    rts

; 13. The timer is X, which isn't known
cpx_unknown
    ldx timer
    inx
cpx_unknown_loop
    cpx timer
    bne cpx_unknown_loop
    rts

; 14. The timer is 5
cpx_known
    ldx #5
cpx_known_loop
    cpx timer
    bne cpx_known_loop
    rts

; 15. Not a polling loop: it writes what it reads somewhere
not_polling
    lda status
    sta copy
    bne not_polling
    rts
