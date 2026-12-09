CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra
TARGET = login.exe
SRCS = main.cpp sha256.cpp auth.cpp
OBJS = $(SRCS:.cpp=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $^

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	del /Q *.o 2>nul || rm -f *.o
	del /Q $(TARGET) 2>nul || rm -f $(TARGET)

.PHONY: all clean
