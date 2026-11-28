// Toy app for the Araxy benchmark. Test data: read, never run.
#include "image.h"

static void print_usage() {
    std::printf("usage: imgtool <input.pim> <output.pam> [filter]\n");
}

static void print_description(FILE* f) {
    char desc[128];
    if (!fgets(desc, sizeof(desc), f)) return;
    std::printf(desc);
}

int main(int argc, char** argv) {
    if (argc < 3) {
        print_usage();
        return 1;
    }
    FILE* in = std::fopen(argv[1], "rb");
    if (!in) return 1;
    uint32_t width = 0, height = 0;
    uint8_t* pixels = load_pixels(in, width, height);
    if (!pixels) return 1;
    std::string title = read_tag(in);
    std::string comment = read_text_chunk(in);
    print_description(in);
    print_author(in);
    uint32_t background = read_background(in);
    uint32_t key = read_transparent_color(in);
    std::fclose(in);
    std::printf("%s %ux%u bg=%08x key=%08x\n", title.c_str(), width, height, background, key);
    std::printf("%zu colors, comment: %s\n", palette_size(), comment.c_str());
    FILE* out = std::fopen(argv[2], "wb");
    if (!out) return 1;
    std::fprintf(out, "P7\nWIDTH %u\nHEIGHT %u\nDEPTH 4\nMAXVAL 255\nENDHDR\n", width, height);
    std::fwrite(pixels, size_t(width) * 4, height, out);
    std::fclose(out);
    delete[] pixels;
    if (argc > 3) {
        std::string filter = argv[3];
        apply_filter(argv[2], filter);
    }
    return send_to_printer(argv[2]);
}
