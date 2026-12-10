; A BBC Micro program (December 2026), for python/sound_keys.py: it writes
; to the SN76489 sound chip and reads the keyboard straight through the
; System VIA, as games do. acornhardware.py names and comments a routine
; that writes A to the sound chip and one that tests the key whose internal
; number is in X, comments each call to one with a known value with what it
; does (e.g. 'Silence tone 1 (sound chip byte &9F)', "Is the 'SPACE' key
; pressed? (reading the keyboard directly)"), and does the same for a
; write and a key test in straight-line code. Not commented: a call with A
; from memory, and a routine with a forward branch. Assemble with:
;
;   acme -o ../orig/sound_keys.orig sound_keys.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

SYSTEM_VIA_ORB = $fe40
SYSTEM_VIA_DDRA = $fe43
SYSTEM_VIA_ORA_NH = $fe4f

volume = $70

    * = $2000

start
    ; Silence all four channels
    lda #$9f
    jsr write_sound
    lda #$bf
    jsr write_sound
    lda #$df
    jsr write_sound
    lda #$ff
    jsr write_sound
    ; Tone 1 at full volume, with a pitch in two bytes
    lda #$90
    jsr write_sound
    lda #$8a
    jsr write_sound
    lda #$0c
    jsr write_sound
    ; White noise at the medium rate, and periodic noise at tone 3's
    lda #$e5
    jsr write_sound
    lda #$e3
    jsr write_sound
    ; Not commented: A from memory
    lda volume
    jsr write_sound

    ; Keys: SPACE and Z
    ldx #$62
    jsr test_key
    ldx #$61
    jsr test_key

    ; A write and a key test in straight-line code
    sei
    lda #$ff
    sta SYSTEM_VIA_DDRA
    lda #$df
    sta SYSTEM_VIA_ORA_NH
    lda #0
    sta SYSTEM_VIA_ORB
    lda #8
    sta SYSTEM_VIA_ORB
    lda #$7f
    sta SYSTEM_VIA_DDRA
    lda #3
    sta SYSTEM_VIA_ORB
    lda #$70
    sta SYSTEM_VIA_ORA_NH
    lda SYSTEM_VIA_ORA_NH
    ldx #$0b
    stx SYSTEM_VIA_ORB
    cli
    jsr not_a_routine
    rts

write_sound
    pha
    lda #$ff
    sta SYSTEM_VIA_DDRA
    pla
    sta SYSTEM_VIA_ORA_NH
    pha
    lda #0
    sta SYSTEM_VIA_ORB
    nop
    nop
    lda #8
    sta SYSTEM_VIA_ORB
    pla
    rts

test_key
    sei
    lda #3
    sta SYSTEM_VIA_ORB
    lda #$7f
    sta SYSTEM_VIA_DDRA
    stx SYSTEM_VIA_ORA_NH
    ldx SYSTEM_VIA_ORA_NH
    lda #$0b
    sta SYSTEM_VIA_ORB
    txa
    cli
    rts

not_a_routine
    bmi skip
    sta SYSTEM_VIA_ORA_NH
    lda #0
    sta SYSTEM_VIA_ORB
    lda #8
    sta SYSTEM_VIA_ORB
skip
    rts
