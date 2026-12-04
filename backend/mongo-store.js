"use strict";
const { MongoClient, ObjectId } = require("mongodb");
const oid = (id) => (typeof id === "string" && /^[a-f0-9]{24}$/i.test(id) ? new ObjectId(id) : null);

const fromDb = (d) => {
  if (!d) return null;
  const { _id, ...rest } = d;
  return { ...rest, id: rest.id || String(_id) };
};

async function connect(uri) {
  if (!global.__moasMongoClient) {
    const client = new MongoClient(uri, { maxPoolSize: 10, serverSelectionTimeoutMS: 10000 });
    global.__moasMongoClient = client.connect().catch((e) => { global.__moasMongoClient = null; throw e; });
  }
  return global.__moasMongoClient;
}

async function createMongoStore(uri, dbName) {
  if (!uri) throw new Error("MONGODB_URI is not set");
  const client = await connect(uri);
  const db = dbName ? client.db(dbName) : client.db();

  if (!global.__moasIndexes) {
    global.__moasIndexes = (async () => {
      const ex = db.collection("expenses");
      const tasks = [
        ex.createIndex({ txnKey: 1 }, { unique: true, partialFilterExpression: { txnKey: { $type: "string" } }, name: "uniq_txnKey" }),
        ex.createIndex({ salaryKey: 1 }, { unique: true, partialFilterExpression: { salaryKey: { $type: "string" } }, name: "uniq_salaryKey" }),
        ex.createIndex({ date: 1 }, { name: "by_date" }),
        db.collection("users").createIndex({ username: 1 }, { unique: true, name: "uniq_username" }),
      ];
      for (const t of tasks) { try { await t; } catch (e) { console.warn("[MOAS] index:", e.message); } }
    })();
  }
  await global.__moasIndexes;

  const col = (name) => db.collection(name);
  const filterFor = async (name, id) => {
    const legacy = (await col(name).findOne({ id, _id: { $ne: id } }, { projection: { _id: 1 } })) ||
      (oid(id) && (await col(name).findOne({ _id: oid(id) }, { projection: { _id: 1 } })));
    return legacy ? { _id: legacy._id } : { _id: id };
  };

  return {
    async all(name) { return (await col(name).find({}).toArray()).map(fromDb); },
    async find(name, query) { return (await col(name).find(query).toArray()).map(fromDb); },
    async get(name, id) { return fromDb((await col(name).findOne({ _id: id })) || (await col(name).findOne({ id })) || (oid(id) ? await col(name).findOne({ _id: oid(id) }) : null)); },
    async put(name, doc) {
      const { id, ...rest } = doc;
      await col(name).replaceOne(await filterFor(name, id), { ...rest, id }, { upsert: true });
    },
    async del(name, id) { const or = [{ _id: id }, { id }]; if (oid(id)) or.push({ _id: oid(id) }); await col(name).deleteMany({ $or: or }); },
    async getConfig() {
      // existing app stores config in "app_config"; older builds used "config"
      const d = (await col("app_config").findOne({ _id: "main" })) || (await col("config").findOne({ _id: "main" }));
      if (!d) return null;
      const { _id, ...rest } = d;
      return rest;
    },
    async putConfig(cfg) { await col("app_config").replaceOne({ _id: "main" }, cfg, { upsert: true }); },
    async nextSeq(name, initFn, bumpTo) {
      const c = col("counters");
      let cur = await c.findOne({ _id: name });
      if (!cur) {
        const start = initFn ? await initFn() : 0;
        try { await c.insertOne({ _id: name, seq: start }); } catch (e) { if (e.code !== 11000) throw e; }
      }
      if (bumpTo != null) { await c.updateOne({ _id: name }, { $max: { seq: bumpTo } }); return bumpTo; }
      const r = await c.findOneAndUpdate({ _id: name }, { $inc: { seq: 1 } }, { returnDocument: "after" });
      const d = r && r.value !== undefined && r.seq === undefined ? r.value : r;
      return d.seq;
    },
  };
}

module.exports = { createMongoStore };
