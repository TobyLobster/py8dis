; Polling loops that compare two bytes, delay loops with CPX or CPY, and
; loops that compare two numbers of several bytes (December 2026), for
; waits_and_compares (see its control file).
; Assemble with: acme -o ../orig/waits_and_compares.orig waits_and_compares.asm

timer = $70
limit = $71
count = $72                         ; two bytes
ptr = $74                           ; two bytes
score = $2100                       ; three bytes
hiscore = $2103                     ; three bytes
limits = $2110

    * = $2000

start
    ; 1. 'Wait until timer is limit or more'
-
    lda timer
    cmp limit
    bcc -

    ; 2. 'Wait until timer isn't limit'
-
    lda timer
    cmp limit
    beq -

    ; 3. 'Wait until count (16 bits) is 0'
-
    lda count
    ora count+1
    bne -

    ; 4. 'Wait until timer is less than limits,X'
    ldx #3
-
    lda timer
    cmp limits,x
    bcs -

    ; 5. 'Wait for 629 cycles' (DEX, then CPX #0)
    ldx #$5a
-
    dex
    cpx #0
    bne -

    ; 6. 'Wait for 34 cycles' (INY up to 5, from 0)
    ldy #0
-
    iny
    cpy #5
    bne -

    ; 7. 'Compare the 3-byte numbers at score and hiscore (high byte
    ; last): go to smaller if score is smaller, larger if it's larger'
    ldx #2
-
    lda score,x
    cmp hiscore,x
    bcc smaller
    bne larger
    dex
    bpl -
    ; 8. 'Compare the 4-byte numbers at score and (ptr)+2 (high byte
    ; first): ...', with Y going up from 2
    ldy #2
    ldx #0
-
    lda score,x
    cmp (ptr),y
    bcc smaller
    bne larger
    inx
    iny
    cpy #6
    bne -
    ; 9. Not commented: X isn't known coming in
    ldx timer
    ldy #2
-
    lda score,x
    cmp hiscore,y
    bcc smaller
    bne larger
    dex
    dey
    bpl -
smaller
    rts
larger
    rts
