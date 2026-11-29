; Assemble with Baron, which writes the program to the file named in its
; section (move_from_top_of_memory_baron), in the folder given with -p:
;     baron -p . move_from_top_of_memory_baron.asm

; Memory locations

; Zero page (&0000-&00ff)
l0070   = &0070

section pydis, org = &ffe0, filename = "move_from_top_of_memory_baron"

; &ffe0 referenced 1 time by &0900[1]
.pydis_start
    ; On Exit:
    ;     l0070: 1
    lda #1                                                            ; ffe0: a9 01       ..
    sta l0070                                                         ; ffe2: 85 70       .p
    rts                                                               ; ffe4: 60          `

    equb &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea        ; ffe5: ea ea ea... ...

; Move 1: &fff0 to &0900 for length 16
    section move_1, org = &0900
.start
    jsr pydis_start                                                   ; fff0: 20 e0 ff     .. :0900[1]
    lda l0070                                                         ; fff3: a5 70       .p  :0903[1]
    rts                                                               ; fff5: 60          `   :0905[1]

    equb &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea, &ea             ; fff6: ea ea ea... ... :0906[1]
    endsection

.pydis_end


endsection

; Label references by decreasing frequency:
;     l0070:         2
;     pydis_start:   1

; Automatically generated labels:
;     l0070

; Stats:
;
;     Total size (Code + Data) = 32 bytes
;     Code                     = 11 bytes (34%)
;     Data                     = 21 bytes (66%)
;
;     Number of instructions   = 6
;     Number of data bytes     = 21 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
