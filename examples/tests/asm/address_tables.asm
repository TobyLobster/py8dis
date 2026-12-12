; Tables of addresses loaded into a pointer (December 2026), for
; python/address_tables.py: an entry of a table of pointers copied into a
; pointer that's used somewhere else (in a subroutine, through '(ptr),y', or
; as the operand of an instruction the code changes), with the index known
; or not; the tables, low and high bytes apart or together as words, are
; marked as addresses with labels where they point, and the loads say
; 'Set ptr to the address at table+X'. With the index not known, a table is
; as many entries as point into the program, up to another table, perhaps
; after a first entry that's a placeholder. A table of addresses outside the
; program, with the index not known, is rightly left as bytes. Assemble
; with:
;
;   acme -o ../orig/address_tables.orig address_tables.asm
;
; (It isn't meant to do anything useful when run.)

!cpu 6502

ptr = $70
ptr2 = $72
which = $74
screen = $5800

    * = $2000

start
    ; 1. Split tables, the index known to be 0 to 3 (but the table of low
    ; bytes is 3 long), the pointer used in a subroutine: 'A table of 3
    ; pointers (loaded at $2005)'
    lda which
    and #3
    tax
    lda messages_lo,x
    sta ptr
    lda messages_hi,x
    sta ptr+1
    jsr print_ptr

    ; 2. Words, the index not known (but even): as many as point into the
    ; program, up to the next table
    lda which
    asl
    tax
    lda sprites,x
    sta ptr2
    lda sprites+1,x
    sta ptr2+1
    jsr draw

    ; 3. Words with a first entry that's a placeholder (0)
    lda which
    asl
    tay
    lda levels,y
    sta ptr2
    lda levels+1,y
    sta ptr2+1
    jsr draw

    ; 4. The operand of an instruction the code changes: 'Set
    ; copy_source+1 to the address at sprites+X'
    lda which
    asl
    tax
    lda sprites,x
    sta copy_source+1
    lda sprites+1,x
    sta copy_source+2
    ldx #7
copy_source
    lda $ffff,x
    sta $3000,x
    dex
    bpl copy_source

    ; 5. The first table loaded again, into the other pointer
    ldx which
    lda messages_lo,x
    sta ptr2
    lda messages_hi,x
    sta ptr2+1
    jsr draw

    ; 6. Not marked: addresses of screen memory, outside the program
    lda which
    asl
    tax
    lda rows,x
    sta ptr
    lda rows+1,x
    sta ptr+1
    jsr draw
    rts

print_ptr
    ldy #0
print_loop
    lda (ptr),y
    beq print_done
    jsr $ffee
    iny
    bne print_loop
print_done
    rts

draw
    ldy #7
draw_loop
    lda (ptr2),y
    sta (ptr),y
    dey
    bpl draw_loop
    rts

messages_lo
    !byte <message1, <message2, <message3
messages_hi
    !byte >message1, >message2, >message3

sprites
    !word sprite1, sprite2, sprite3, sprite4
other_table
    !byte 1, 2, 3, 4, 5, 6, 7, 8

levels
    !word 0, level1, level2, level3

rows
    !word screen, screen + 320, screen + 640, screen + 960

message1
    !text "One", 0
message2
    !text "Two", 0
message3
    !text "Three", 0
sprite1
    !byte 1, 2, 3, 4, 5, 6, 7, 8
sprite2
    !byte 2, 3, 4, 5, 6, 7, 8, 9
sprite3
    !byte 3, 4, 5, 6, 7, 8, 9, 10
sprite4
    !byte 4, 5, 6, 7, 8, 9, 10, 11
level1
    !byte 10, 20
level2
    !byte 30, 40
level3
    !byte 50, 60

    ; 7. Something that reads other_table, so that it's a table of its own
read_other
    lda other_table,x
    rts
