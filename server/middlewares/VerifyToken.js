import auth from "../config/firebase-config.js";

export const VerifyToken = async (req, res, next) => {
  const authorization = req.headers.authorization;
  const match = typeof authorization === "string"
    ? /^Bearer\s+(.+)$/i.exec(authorization.trim())
    : null;
  const token = match?.[1];

  if (!token) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  try {
    const decodeValue = await auth.verifyIdToken(token);
    if (decodeValue) {
      req.user = decodeValue;
      return next();
    }
  } catch (error) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  return res.status(401).json({ message: "Unauthorized" });
};

export const VerifySocketToken = async (socket, next) => {
  const token = socket.handshake.auth.token;

  if (!token) {
    return next(new Error("Unauthorized"));
  }

  try {
    const decodeValue = await auth.verifyIdToken(token);

    if (decodeValue) {
      socket.user = decodeValue;

      return next();
    }
  } catch (error) {
    return next(new Error("Unauthorized"));
  }

  return next(new Error("Unauthorized"));
};
