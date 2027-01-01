CC := clang
CFLAGS := -O3 -Wall -Wextra -std=c11
LDFLAGS := -lssl -lcrypto -pthread

TARGET := subscan
SRC := subscan.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
