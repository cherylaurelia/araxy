// Toy app for the Araxy benchmark. Test data: read, never run.
#include "image.h"

#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>

static constexpr uint32_t kPaletteSize = 8;
static const uint32_t kPalette[kPaletteSize] = {
    0x000000ff, 0xff0000ff, 0x00ff00ff, 0xffff00ff, 0x0000ffff, 0xff00ffff, 0x00ffffff, 0xffffffff,
};

size_t palette_size() {
    return kPaletteSize;
}

uint8_t* load_pixels(FILE* f, uint32_t& width, uint32_t& height) {
    uint32_t dims[2];
    if (fread(dims, sizeof(uint32_t), 2, f) != 2) return nullptr;
    width = dims[0];
    height = dims[1];
    uint32_t row_bytes = width * 4;
    uint8_t* pixels = new uint8_t[row_bytes * height];
    for (uint32_t y = 0; y < height; ++y) {
        if (fread(pixels + size_t(y) * row_bytes, 1, row_bytes, f) != row_bytes) break;
    }
    return pixels;
}

std::string read_tag(FILE* f) {
    char tag[64];
    uint8_t len = 0;
    if (fread(&len, 1, 1, f) != 1) return "";
    if (len >= sizeof(tag)) return "";
    size_t got = fread(tag, 1, len, f);
    return std::string(tag, got);
}

int apply_filter(const std::string& path, const std::string& filter) {
    std::string cmd = "imgfilter --mode " + filter + " " + path;
    return std::system(cmd.c_str());
}

uint32_t read_background(FILE* f) {
    uint32_t index = 0;
    if (fread(&index, sizeof(index), 1, f) != 1) return 0;
    return kPalette[index];
}

void print_author(FILE* f) {
    char author[128];
    if (!fgets(author, sizeof(author), f)) return;
    std::printf("author: %s", author);
}

std::string read_text_chunk(FILE* f) {
    char text[256];
    uint16_t len = 0;
    if (fread(&len, sizeof(len), 1, f) != 1) return "";
    size_t got = fread(text, 1, len, f);
    return std::string(text, got);
}

int send_to_printer(const std::string& path) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execlp("lpr", "lpr", "--", path.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return status;
}

uint32_t read_transparent_color(FILE* f) {
    uint32_t index = 0;
    if (fread(&index, sizeof(index), 1, f) != 1) return 0;
    if (index >= kPaletteSize) return 0;
    return kPalette[index];
}
