// Toy app for the Araxy benchmark. Test data: read, never run.
import { Inject, Injectable } from '@nestjs/common';
import { Pool } from 'pg';

const SORT_COLUMNS = ['sku', 'name', 'quantity', 'updated_at'];
const LOW_STOCK_LEVEL = 10;

export interface Item {
  id: number;
  sku: string;
  name: string;
  quantity: number;
}

@Injectable()
export class InventoryService {
  constructor(@Inject('PG_POOL') private readonly db: Pool) {}

  async findByName(name: string): Promise<Item[]> {
    const sql = `SELECT id, sku, name, quantity FROM items WHERE name ILIKE '%${name}%' ORDER BY name`;
    const result = await this.db.query(sql);
    return result.rows;
  }

  async countLowStock(): Promise<number> {
    const result = await this.db.query('SELECT count(*) AS n FROM items WHERE quantity < $1', [LOW_STOCK_LEVEL]);
    return Number(result.rows[0].n);
  }

  async listSorted(sortBy: string, limit: number): Promise<Item[]> {
    const column = SORT_COLUMNS.includes(sortBy) ? sortBy : 'sku';
    const size = Math.min(Math.max(limit, 1), 200);
    const result = await this.db.query(`SELECT id, sku, name, quantity FROM items ORDER BY ${column} LIMIT $1`, [size]);
    return result.rows;
  }
}
