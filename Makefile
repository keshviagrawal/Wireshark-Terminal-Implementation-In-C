# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -std=c99
LDFLAGS = -lpcap
TARGET = cshark

# Source files
SRCS = cshark.c dissect.c

# Object files (derived from source files)
OBJS = $(SRCS:.c=.o)

# Default target
all: $(TARGET)

# Rule to link the object files into the final executable
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJS) $(LDFLAGS)

# Generic rule to compile a .c file into a .o file
%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Rule to clean up the build directory
clean:
	rm -f $(TARGET) $(OBJS)

# Rule to run the program with sudo
run: all
	@echo "Running C-Shark with root privileges..."
	@sudo ./$(TARGET)
