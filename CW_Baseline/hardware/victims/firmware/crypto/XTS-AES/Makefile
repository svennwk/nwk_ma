INC=-I.

default: all

all: test test.o aescrypt.o aeskey.o aestab.o xts.o

test:   test.o aescrypt.o aeskey.o aestab.o xts.o
	gcc $(INC) test.o aescrypt.o aeskey.o aestab.o xts.o -o test
	
aescrypt.o: aescrypt.c
	gcc $(INC) -c aescrypt.c
	
aeskey.o: aeskey.c
	gcc $(INC) -c aeskey.c
	
aestab.o: aestab.c
	gcc $(INC) -c aestab.c
	
xts.o: xts.c
	gcc $(INC) -c xts.c
	
test.o: test.c
	gcc $(INC) -c test.c

clean:
	rm -r *.o
