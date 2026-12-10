; Assemble with Merlin 32, which writes the program to the file DSK names
; (os_wrappers_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . os_wrappers_merlin32.asm

    typ $06
    dsk os_wrappers_merlin32

; Constants
inkey_key_space             equ 157
inkey_key_z                 equ 158
osbyte_flush_buffer_class   equ 15
osbyte_inkey                equ 129
osbyte_vsync                equ 19
osword_envelope             equ 8
osword_sound                equ 7

; Memory locations

; Zero page ($00-$ff)
key equ $70

; MOS entry points ($ffb3-$fff9)
OSWORD  equ $fff1
OSBYTE  equ $fff4

    org $2000

pydis_start
start
    ldx #inkey_key_space                                              ; 2000: a2 9d       ..  ; X=inkey key value
    jsr sub_c2030                                                     ; 2002: 20 30 20     0  ; Is the 'SPACE' key pressed?
    ldx #inkey_key_z                                                  ; 2005: a2 9e       ..  ; X=inkey key value
    jsr sub_c2030                                                     ; 2007: 20 30 20     0  ; Is the 'Z' key pressed?
    ldx key                                                           ; 200a: a6 70       .p
    jsr sub_c2030                                                     ; 200c: 20 30 20     0
    ldx #0                                                            ; 200f: a2 00       ..
    jsr sub_c203a                                                     ; 2011: 20 3a 20     :  ; Flush all buffers (X=0)
    ldx #1                                                            ; 2014: a2 01       ..
    jsr sub_c203a                                                     ; 2016: 20 3a 20     :  ; Flush input buffers (X non-zero)
    ldx #<l2065                                                       ; 2019: a2 65       .e
    ldy #>l2065                                                       ; 201b: a0 20       .
    jsr sub_c2044                                                     ; 201d: 20 44 20     D  ; ENVELOPE command
    ldx #<l205d                                                       ; 2020: a2 5d       .]
    ldy #>l205d                                                       ; 2022: a0 20       .
    jsr sub_c203f                                                     ; 2024: 20 3f 20     ?  ; SOUND command
    jsr sub_c204a                                                     ; 2027: 20 4a 20     J
    ldx #inkey_key_space                                              ; 202a: a2 9d       ..  ; X=inkey key value
    jsr sub_c2053                                                     ; 202c: 20 53 20     S
    rts                                                               ; 202f: 60          `

sub_c2030
    lda #osbyte_inkey                                                 ; 2030: a9 81       ..
    ldy #$ff                                                          ; 2032: a0 ff       ..
    jsr OSBYTE                                                        ; 2034: 20 f4 ff     .. ; Read a specific key (or read machine type)
    cpx #$ff                                                          ; 2037: e0 ff       ..
    rts                                                               ; 2039: 60          `

sub_c203a
    lda #osbyte_flush_buffer_class                                    ; 203a: a9 0f       ..
    jmp OSBYTE                                                        ; 203c: 4c f4 ff    L.. ; Flush all buffers (X=0), or just input buffers (X non-zero)

sub_c203f
    lda #osword_sound                                                 ; 203f: a9 07       ..
    jmp OSWORD                                                        ; 2041: 4c f1 ff    L.. ; SOUND command

sub_c2044
    lda #osword_envelope                                              ; 2044: a9 08       ..
    jsr OSWORD                                                        ; 2046: 20 f1 ff     .. ; ENVELOPE command
    rts                                                               ; 2049: 60          `

sub_c204a
    lda #osbyte_vsync                                                 ; 204a: a9 13       ..
    ldx #0                                                            ; 204c: a2 00       ..
    ldy #0                                                            ; 204e: a0 00       ..
    jmp OSBYTE                                                        ; 2050: 4c f4 ff    L.. ; Wait for vertical sync

sub_c2053
    pha                                                               ; 2053: 48          H
    lda #osbyte_inkey                                                 ; 2054: a9 81       ..
    ldy #$ff                                                          ; 2056: a0 ff       ..
    jsr OSBYTE                                                        ; 2058: 20 f4 ff     .. ; Is the 'SPACE' key pressed?
    pla                                                               ; 205b: 68          h
    rts                                                               ; 205c: 60          `

l205d
    dfb 1, 0, $f1, $ff, $64, 0, $14, 0                                ; 205d: 01 00 f1... ... ; Channel (2 bytes) ; Amplitude (2 bytes) ; Pitch (2 bytes) ; Duration (2 bytes)
l2065
    dfb 1, 1, 0, 0, 0, 0, 0, 0, $7e, 0, 0, $82, $7e, 0                ; 2065: 01 01 00... ... ; Envelope Number (1-16) and rest of definition (14 bytes)
pydis_end

    err l205d & $ff - $5d
    err l2065 & $ff - $65
    err l205d & $ffff / $0100 - $20
    err l2065 & $ffff / $0100 - $20

; Automatically generated labels:
;     l205d
;     l2065
;     sub_c2030
;     sub_c203a
;     sub_c203f
;     sub_c2044
;     sub_c204a
;     sub_c2053

; Stats:
;
;     Total size (Code + Data) = 115 bytes
;     Code                     = 93 bytes (81%)
;     Data                     = 22 bytes (19%)
;
;     Number of instructions   = 42
;     Number of data bytes     = 22 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
