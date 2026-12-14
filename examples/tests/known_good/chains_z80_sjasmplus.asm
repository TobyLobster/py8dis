; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

    org $8000

pydis_start:
start:
    ld a,(store)                                                      ; 8000: 3a f3 80    :..
    call chain                                                        ; 8003: cd 50 80    .P.
    ld a,(store)                                                      ; 8006: 3a f3 80    :..
    call same_place                                                   ; 8009: cd 5f 80    ._.
    ld a,(store)                                                      ; 800c: 3a f3 80    :..
    call ladder                                                       ; 800f: cd 6d 80    .m.
    ld a,(store)                                                      ; 8012: 3a f3 80    :..
    call chosen                                                       ; 8015: cd 8a 80    ...
    ld a,(store)                                                      ; 8018: 3a f3 80    :..
    call too_short                                                    ; 801b: cd 9f 80    ...
    ld a,(store)                                                      ; 801e: 3a f3 80    :..
    call return_otherwise                                             ; 8021: cd a8 80    ...
    ld a,(store)                                                      ; 8024: 3a f3 80    :..
    call saves_b                                                      ; 8027: cd b6 80    ...
    ld a,(store)                                                      ; 802a: 3a f3 80    :..
    call spaces                                                       ; 802d: cd c0 80    ...
    ld a,(store)                                                      ; 8030: 3a f3 80    :..
    call with_a                                                       ; 8033: cd c9 80    ...
    ld a,(store)                                                      ; 8036: 3a f3 80    :..
    call two_calls                                                    ; 8039: cd d4 80    ...
    ld a,(store)                                                      ; 803c: 3a f3 80    :..
    call not_saved                                                    ; 803f: cd df 80    ...
    ret                                                               ; 8042: c9          .

one:
    ld a,1                                                            ; 8043: 3e 01       >.
    ret                                                               ; 8045: c9          .

two:
    ld a,2                                                            ; 8046: 3e 02       >.
    ret                                                               ; 8048: c9          .

other:
    ld a,3                                                            ; 8049: 3e 03       >.
    ret                                                               ; 804b: c9          .

consonant:
    ld a,4                                                            ; 804c: 3e 04       >.
    ret                                                               ; 804e: c9          .

done:
    ret                                                               ; 804f: c9          .

chain:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     HL is preserved
    ; If A is 1 go to one, if 2 go to two, if 3 return, otherwise go to other
    cp 1                                                              ; 8050: fe 01       ..
    jr z,one                                                          ; 8052: 28 ef       (.
    cp 2                                                              ; 8054: fe 02       ..
    jp z,two                                                          ; 8056: ca 46 80    .F.
    cp 3                                                              ; 8059: fe 03       ..
    ret z                                                             ; 805b: c8          .
    jp other                                                          ; 805c: c3 49 80    .I.

same_place:
    ; On Entry:
    ;     A and HL are inputs
    ; If A is $61, $65 or $69 go to vowel, otherwise go to consonant
    cp $61                                                            ; 805f: fe 61       .a
    jr z,vowel                                                        ; 8061: 28 08       (.
    cp $65                                                            ; 8063: fe 65       .e
    jr z,vowel                                                        ; 8065: 28 04       (.
    cp $69                                                            ; 8067: fe 69       .i
    jr nz,consonant                                                   ; 8069: 20 e1        .
vowel:
    inc hl                                                            ; 806b: 23          #
    ret                                                               ; 806c: c9          .

ladder:
    ; On Entry:
    ;     A is an input
    ; If A is 1 go to c8071, if 2 go to c807b, if 3 go on, otherwise go to other
    cp 1                                                              ; 806d: fe 01       ..
    jr nz,c8077                                                       ; 806f: 20 06        .
c8071:
    ld hl,0                                                           ; 8071: 21 00 00    !..
    jp done                                                           ; 8074: c3 4f 80    .O.

c8077:
    cp 2                                                              ; 8077: fe 02       ..
    jr nz,c807f                                                       ; 8079: 20 04        .
c807b:
    ld hl,1                                                           ; 807b: 21 01 00    !..
    ret                                                               ; 807e: c9          .

c807f:
    cp 3                                                              ; 807f: fe 03       ..
    jp nz,other                                                       ; 8081: c2 49 80    .I.
    ld hl,2                                                           ; 8084: 21 02 00    !..
    jp done                                                           ; 8087: c3 4f 80    .O.

chosen:
    ; On Entry:
    ;     A is an input
    ; Set A to $15 if A is 1, $2a if 2 or 3, $3f otherwise, then return
    cp 1                                                              ; 808a: fe 01       ..
    jr z,c8099                                                        ; 808c: 28 0b       (.
    cp 2                                                              ; 808e: fe 02       ..
    jr z,c809c                                                        ; 8090: 28 0a       (.
    cp 3                                                              ; 8092: fe 03       ..
    jr z,c809c                                                        ; 8094: 28 06       (.
    ld a,$3f                                                          ; 8096: 3e 3f       >?
    ret                                                               ; 8098: c9          .

c8099:
    ld a,$15                                                          ; 8099: 3e 15       >.
    ret                                                               ; 809b: c9          .

c809c:
    ld a,$2a                                                          ; 809c: 3e 2a       >*
    ret                                                               ; 809e: c9          .

too_short:
    ; On Entry:
    ;     A is an input
    cp 1                                                              ; 809f: fe 01       ..
    jr z,one                                                          ; 80a1: 28 a0       (.
    cp 2                                                              ; 80a3: fe 02       ..
    jr z,two                                                          ; 80a5: 28 9f       (.
    ret                                                               ; 80a7: c9          .

return_otherwise:
    ; On Entry:
    ;     A is an input
    ; If A is 1 go to one, if 2 go to two, if 3 go on, otherwise return
    cp 1                                                              ; 80a8: fe 01       ..
    jr z,one                                                          ; 80aa: 28 97       (.
    cp 2                                                              ; 80ac: fe 02       ..
    jr z,two                                                          ; 80ae: 28 96       (.
    cp 3                                                              ; 80b0: fe 03       ..
    ret nz                                                            ; 80b2: c0          .
    ld a,0                                                            ; 80b3: 3e 00       >.
    ret                                                               ; 80b5: c9          .

saves_b:
    ld b,8                                                            ; 80b6: 06 08       ..
    ; Call changes_b 8 times
loop_c80b8:
    push bc                                                           ; 80b8: c5          .
    call changes_b                                                    ; 80b9: cd e7 80    ...
    pop bc                                                            ; 80bc: c1          .
    djnz loop_c80b8                                                   ; 80bd: 10 f9       ..
    ret                                                               ; 80bf: c9          .

spaces:
    ; On Entry:
    ;     A is an input
    ld b,a                                                            ; 80c0: 47          G
    ; Print B spaces (0 for 256)
loop_c80c1:
    push bc                                                           ; 80c1: c5          .
    ld a,$20                                                          ; 80c2: 3e 20       >
    rst $10                                                           ; 80c4: d7          .   ; Print ' '
    pop bc                                                            ; 80c5: c1          .
    djnz loop_c80c1                                                   ; 80c6: 10 f9       ..
    ret                                                               ; 80c8: c9          .

with_a:
    ; On Entry:
    ;     A is an input
    and a                                                             ; 80c9: a7          .
    ret z                                                             ; 80ca: c8          .
    ld b,a                                                            ; 80cb: 47          G
    ld a,7                                                            ; 80cc: 3e 07       >.
    ; Call keeps_b B times, with A = 7
loop_c80ce:
    call keeps_b                                                      ; 80ce: cd ea 80    ...
    djnz loop_c80ce                                                   ; 80d1: 10 fb       ..
    ret                                                               ; 80d3: c9          .

two_calls:
    ; On Entry:
    ;     A is an input
    ld b,3                                                            ; 80d4: 06 03       ..
    ; Call keeps_b then keeps_b_2, 3 times
loop_c80d6:
    call keeps_b                                                      ; 80d6: cd ea 80    ...
    call keeps_b_2                                                    ; 80d9: cd ee 80    ...
    djnz loop_c80d6                                                   ; 80dc: 10 f8       ..
    ret                                                               ; 80de: c9          .

not_saved:
    ld b,4                                                            ; 80df: 06 04       ..
loop_c80e1:
    call changes_b                                                    ; 80e1: cd e7 80    ...
    djnz loop_c80e1                                                   ; 80e4: 10 fb       ..  ; ALWAYS branch

    ret                                                               ; 80e6: c9          .

changes_b:
    ; On Exit:
    ;     B: 0
    ld b,0                                                            ; 80e7: 06 00       ..
    ret                                                               ; 80e9: c9          .

keeps_b:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     A and B are preserved
    ld (store),a                                                      ; 80ea: 32 f3 80    2..
    ret                                                               ; 80ed: c9          .

keeps_b_2:
    ; On Exit:
    ;     A and B are preserved
    ld hl,$80f3                                                       ; 80ee: 21 f3 80    !..
    inc (hl)                                                          ; 80f1: 34          4
    ret                                                               ; 80f2: c9          .

store:
    db 0                                                              ; 80f3: 00          .
pydis_end:


; Automatically generated labels:
;     c8071
;     c8077
;     c807b
;     c807f
;     c8099
;     c809c
;     loop_c80b8
;     loop_c80c1
;     loop_c80ce
;     loop_c80d6
;     loop_c80e1

; Stats:
;
;     Total size (Code + Data) = 244 bytes
;     Code                     = 243 bytes (100%)
;     Data                     = 1 bytes (0%)
;
;     Number of instructions   = 120
;     Number of data bytes     = 1 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

