// Toy app for the Araxy benchmark. Test data: read, never run.
import { Body, Controller, Get, Header, Inject, NotFoundException, Param, Post, Query, Res } from '@nestjs/common';
import { Response } from 'express';
import { Db } from 'mongodb';
import { createReadStream } from 'fs';
import { join, resolve, sep } from 'path';
import escapeHtml from 'escape-html';
import { InventoryService } from './inventory.service';

const LABEL_DIR = '/var/lib/inventory/labels';
const MANIFEST_DIR = resolve('/var/lib/inventory/manifests');

@Controller('inventory')
export class InventoryController {
  constructor(
    private readonly inventory: InventoryService,
    @Inject('MONGO_DB') private readonly mongo: Db,
  ) {}

  @Get('search')
  search(@Query('q') q: string) {
    return this.inventory.findByName(q);
  }

  @Get('manifests/:name')
  getManifest(@Param('name') name: string, @Res() res: Response) {
    const target = resolve(MANIFEST_DIR, name);
    if (!target.startsWith(MANIFEST_DIR + sep)) {
      throw new NotFoundException();
    }
    res.setHeader('Content-Type', 'text/csv');
    createReadStream(target).pipe(res);
  }

  @Post('stock/query')
  async findStock(@Body() criteria: Record<string, unknown>) {
    return this.mongo.collection('stock').find(criteria).limit(100).toArray();
  }

  @Get('health')
  async health() {
    const lowStock = await this.inventory.countLowStock();
    return { status: 'ok', lowStock, checkedAt: new Date().toISOString() };
  }

  @Get('labels/:file')
  downloadLabel(@Param('file') file: string, @Res() res: Response) {
    const labelPath = join(LABEL_DIR, file);
    res.setHeader('Content-Type', 'application/pdf');
    createReadStream(labelPath).pipe(res);
  }

  @Get('list')
  list(@Query('sort') sort = 'sku', @Query('limit') limit = '50') {
    return this.inventory.listSorted(sort, Number(limit));
  }

  @Get('notes/preview')
  @Header('Content-Type', 'text/html')
  renderNote(@Query('text') text: string) {
    return `<html><body><h2>Note preview</h2><p>${text}</p></body></html>`;
  }

  @Post('stock/by-sku')
  async stockBySku(@Body() body: { sku: unknown; warehouse?: unknown }) {
    const filter = { sku: String(body.sku), warehouse: String(body.warehouse ?? 'main') };
    return this.mongo.collection('stock').findOne(filter);
  }

  @Get('return')
  goBack(@Query('next') next: string, @Res() res: Response) {
    res.redirect(next || '/inventory');
  }

  @Get('summary')
  @Header('Content-Type', 'text/html')
  summary(@Query('title') title: string) {
    const heading = escapeHtml(title ?? 'Inventory');
    return `<html><body><h1>${heading}</h1><p>Generated ${new Date().toUTCString()}</p></body></html>`;
  }
}
