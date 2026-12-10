; A BBC Micro program (December 2026), for python/acorn_hardware.py, which
; disassembles it with acorn.bbc(): it writes straight to the hardware, as
; games often do, and acornhardware.py comments what each store does. The
; CRTC (a register selected, then a known value or A), the video ULA's
; control and palette registers, the paged ROM select register, the System
; VIA's port B (the addressable latch: the sound chip, keyboard
; auto-scanning, the screen start for hardware scrolling, the LEDs), the
; data direction registers, both VIAs' interrupt enable and flag registers,
; the auxiliary control register, and the timers; and loops that wait for
; an interrupt flag (vertical sync, timer 1). Some stores aren't
; commented: an unknown CRTC register, a value that isn't known, and a
; timer whose low byte a JSR between could have changed. Assemble with:
;
;   acme -o ../orig/acorn_hardware.orig acorn_hardware.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

CRTC_ADDRESS = $fe00
CRTC_DATA = $fe01
ULA_CONTROL = $fe20
ULA_PALETTE = $fe21
ROMSEL = $fe30
ROMSEL_COPY = $f4

SYSTEM_VIA_ORB = $fe40
SYSTEM_VIA_DDRB = $fe42
SYSTEM_VIA_DDRA = $fe43
SYSTEM_VIA_ACR = $fe4b
SYSTEM_VIA_IFR = $fe4d
SYSTEM_VIA_IER = $fe4e

USER_VIA_T1C_L = $fe64
USER_VIA_T1C_H = $fe65
USER_VIA_T1L_L = $fe66
USER_VIA_T1L_H = $fe67
USER_VIA_T2C_L = $fe68
USER_VIA_T2C_H = $fe69
USER_VIA_ACR = $fe6b
USER_VIA_IFR = $fe6d
USER_VIA_IER = $fe6e

scroll = $70
crtc_table = $2200

    * = $2000

start
    ; The CRTC: the cursor off, then the screen start from memory
    lda #10
    sta CRTC_ADDRESS
    lda #$20
    sta CRTC_DATA
    ldx #12
    stx CRTC_ADDRESS
    lda scroll+1
    sta CRTC_DATA
    lda #13
    sta CRTC_ADDRESS
    ldy scroll
    sty CRTC_DATA
    ; (characters per row 0, which blanks the screen)
    ldx #1
    stx CRTC_ADDRESS
    ldx #0
    stx CRTC_DATA

    ; The video ULA: mode 0's control value, and three palette entries
    lda #$9c
    sta ULA_CONTROL
    lda #$07
    sta ULA_PALETTE
    lda #$16
    sta ULA_PALETTE
    lda #$f8
    sta ULA_PALETTE

    ; Page in ROM 4 (and the OS's copy of ROMSEL)
    lda #4
    sta ROMSEL_COPY
    sta ROMSEL

    ; The addressable latch: keyboard, sound chip, screen start, LEDs
    lda #$ff
    sta SYSTEM_VIA_DDRA
    lda #$0f
    sta SYSTEM_VIA_DDRB
    lda #3
    sta SYSTEM_VIA_ORB
    lda #$7f
    sta SYSTEM_VIA_DDRA
    lda #$0b
    sta SYSTEM_VIA_ORB
    lda #0
    sta SYSTEM_VIA_ORB
    lda #8
    sta SYSTEM_VIA_ORB
    lda #$0c
    sta SYSTEM_VIA_ORB
    lda #$0d
    sta SYSTEM_VIA_ORB
    lda #6
    sta SYSTEM_VIA_ORB
    lda #$0f
    sta SYSTEM_VIA_ORB

    ; Interrupts: all of the System VIA's off, then vertical sync on and
    ; its flag cleared; the User VIA's timer 1 on, and all its flags
    ; cleared
    sei
    lda #$7f
    sta SYSTEM_VIA_IER
    lda #$82
    sta SYSTEM_VIA_IER
    lda #2
    sta SYSTEM_VIA_IFR
    lda #$c0
    sta USER_VIA_IER
    lda #$7f
    sta USER_VIA_IFR
    lda #$60
    sta USER_VIA_IER

    ; Timers: timer 1 continuous, started at 10000; its latch 1000; timer
    ; 2 started at 65535; the System VIA's auxiliary control
    lda #$40
    sta USER_VIA_ACR
    lda #<10000
    sta USER_VIA_T1C_L
    lda #>10000
    sta USER_VIA_T1C_H
    lda #<1000
    sta USER_VIA_T1L_L
    lda #>1000
    sta USER_VIA_T1L_H
    lda #$ff
    sta USER_VIA_T2C_L
    sta USER_VIA_T2C_H
    lda #$c3
    sta SYSTEM_VIA_ACR
    cli

    ; Waiting for vertical sync, and for the User VIA's timer 1
    lda #2
wait_vsync
    bit SYSTEM_VIA_IFR
    beq wait_vsync
wait_timer
    lda USER_VIA_IFR
    and #$40
    beq wait_timer

    ; Not commented: a timer's low byte with a JSR before the high byte
    ; (just 'Start User VIA timer 1'), a palette value that isn't known, and
    ; CRTC registers from a table (the register isn't known)
    lda #<5000
    sta USER_VIA_T1C_L
    jsr subroutine
    lda #>5000
    sta USER_VIA_T1C_H
    lda scroll
    sta ULA_PALETTE
    ldx #13
crtc_loop
    lda crtc_table,x
    stx CRTC_ADDRESS
    sta CRTC_DATA
    dex
    bpl crtc_loop

    ; Not commented: a label between selecting the register and writing it
    lda #10
    sta CRTC_ADDRESS
    beq skip
skip
    lda #$20
    sta CRTC_DATA
    rts

subroutine
    rts
