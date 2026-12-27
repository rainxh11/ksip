import { searchIndex } from '../../lib/guides.mjs';

export async function GET() {
  return Response.json(await searchIndex());
}
