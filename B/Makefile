# Makefile for C-Shark

# Compiler
CC = gcc

# Compiler flags:
# -Wall enables all warnings
# -g adds debugging information
CFLAGS = -Wall -g

# Linker flags:
# -lpcap links the libpcap library
LDFLAGS = -lpcap

# The target executable
TARGET = cshark

# The source file
SRCS = cshark.c

# The object file (derived from source)
OBJS = $(SRCS:.c=.o)

# Default target: build the executable
all: $(TARGET)

# Rule to build the target executable
$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(LDFLAGS)

# Rule to compile a .c file into a .o file
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Rule to clean up the directory
clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean