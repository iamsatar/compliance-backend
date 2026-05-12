import "dotenv/config";
import express from "express";
import { apiKeyAuth } from "./middleware/auth";
import auditRouter from "./routes/audit.routes";

const app = express();
const PORT = process.env.PORT ?? 3000;

app.use(express.json());

// All routes are protected by the API key middleware.
app.use(apiKeyAuth);

// --- Register service routes ---
// To add a new service route: import it and register it here.
app.use("/audit", auditRouter);

// Health check (unprotected — useful for ALB/ECS health probes).
// Move above `app.use(apiKeyAuth)` if you want it unauthenticated.
app.get("/health", (_req, res) => {
  res.status(200).json({ status: "ok" });
});

app.listen(PORT, () => {
  console.log(`compliance-backend listening on port ${PORT}`);
});

export default app;
