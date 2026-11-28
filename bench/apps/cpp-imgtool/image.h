// Toy app for the Araxy benchmark. Test data: read, never run.
#pragma once
#include <cstdint>
#include <cstdio>
#include <string>

size_t palette_size();
uint8_t* load_pixels(FILE* f, uint32_t& width, uint32_t& height);
std::string read_tag(FILE* f);
std::string read_text_chunk(FILE* f);
uint32_t read_background(FILE* f);
uint32_t read_transparent_color(FILE* f);
void print_author(FILE* f);
int apply_filter(const std::string& path, const std::string& filter);
int send_to_printer(const std::string& path);
