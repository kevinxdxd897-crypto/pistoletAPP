// Importa bcrypt para encriptar contraseñas
import bcrypt from "bcryptjs";
// Importa CORS para permitir solicitudes desde tu app móvil
import cors from "cors";
// Importa express para manejar rutas y servidor HTTP
import express from "express";
// Importa JWT para generar y verificar tokens de autenticación
import jwt from "jsonwebtoken";
// Importa conexión a PostgreSQL desde tu archivo de base de datos
import pool from "../bd/db.js";

const app = express();
app.use(cors()); // Habilita CORS para permitir peticiones externas
app.use(express.json()); // Permite recibir JSON en las peticiones

// Registro de usuario
app.post("/registro", async (req, res) => {
  const { nombre, correo, contrasena } = req.body;

  // Valida que no haya campos vacíos
  if (!nombre || !correo || !contrasena) {
    return res.status(400).json({ message: "Todos los campos son obligatorios" });
  }

  try {
    // Verifica si el correo ya existe en la base de datos
    const existe = await pool.query(
      "SELECT * FROM usuarios WHERE correo = $1",
      [correo]
    );

    if (existe.rows.length > 0) {
      return res.status(400).json({ message: "El correo ya está registrado" });
    }

    // Encripta la contraseña antes de guardarla
    const hash = bcrypt.hashSync(contrasena, 10);

    // Inserta el nuevo usuario
    await pool.query(
      "INSERT INTO usuarios (nombre, correo, contrasena) VALUES ($1, $2, $3)",
      [nombre, correo, hash]
    );

    res.json({ message: "Usuario registrado correctamente" });
  } catch (error) {
    console.error("Error en /registro:", error);
    res.status(500).json({ message: "Error en el servidor" });
  }
});

// Ruta de inicio de sesion
app.post("/inicio-sesion", async (req, res) => {
  const { correo, contrasena } = req.body;

  // Validación de campos vacíos
  if (!correo || !contrasena) {
    return res.status(400).json({ message: "Completa todos los campos" });
  }

  try {
    // Busca al usuario por correo
    const result = await pool.query(
      "SELECT * FROM usuarios WHERE correo = $1",
      [correo]
    );

    if (result.rows.length === 0) {
      return res.status(400).json({ message: "Usuario no encontrado" });
    }

    const user = result.rows[0];

    // Compara la contraseña ingresada con la encriptada en la BD
    const match = bcrypt.compareSync(contrasena, user.contrasena);
    if (!match) {
      return res.status(400).json({ message: "Contraseña incorrecta" });
    }

    // Genera un token JWT válido por 2 horas
    const token = jwt.sign(
      { id: user.id, correo: user.correo },
      "CLAVE_SECRETA_123",
      { expiresIn: "2h" }
    );

    // Devuelve información básica del usuario y el token
    res.json({
      message: "Inicio de sesión correcto",
      token,
      usuario: {
        id: user.id,
        nombre: user.nombre,
        correo: user.correo
      }
    });
  } catch (error) {
    console.error("Error en /inicio-sesion:", error);
    res.status(500).json({ message: "Error en el servidor" });
  }
});

// MIDDLEWARE de autenticacionn
function auth(req, res, next) {
  // Extrae el token del header Authorization
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "Token requerido" });

  try {
    // Verifica validez del token
    const decoded = jwt.verify(token, "CLAVE_SECRETA_123");
    req.user = decoded; // Guarda los datos del usuario en la request
    next(); // Continúa a la ruta protegida
  } catch (e) {
    res.status(401).json({ error: "Token inválido" });
  }
}

// Obtener los productos
app.get("/productos", async (req, res) => {
  try {
    const result = await pool.query("SELECT * FROM productos");
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: "Error obteniendo productos" });
  }
});

//   AGREGAR PRODUCTO AL CARRITO
app.post("/carrito", auth, async (req, res) => {
  const { idProducto, cantidad } = req.body;
  const usuario = req.user.id; // ID del usuario autenticado

  try {
    await pool.query(
      `INSERT INTO carrito (usuario_id, producto_id, cantidad)
       VALUES ($1, $2, $3)
       ON CONFLICT (usuario_id, producto_id)
       DO UPDATE SET cantidad = carrito.cantidad + EXCLUDED.cantidad`,
      [usuario, idProducto, cantidad]
    );

    res.json({ message: "Carrito actualizado" });
  } catch (e) {
    console.log(e);
    res.status(500).json({ error: "Error actualizando carrito" });
  }
});

// Modificar la cantidad del carrito
app.put("/carrito/:idProducto", auth, async (req, res) => {
  const usuario = req.user.id;
  const { idProducto } = req.params;
  const { cantidad } = req.body;

  try {
    await pool.query(
      `UPDATE carrito SET cantidad = $1 WHERE usuario_id = $2 AND producto_id = $3`,
      [cantidad, usuario, idProducto]
    );

    res.json({ message: "Cantidad actualizada" });
  } catch (e) {
    res.status(500).json({ error: "Error modificando carrito" });
  }
});

// Vacia el carrito
app.delete("/carrito", auth, async (req, res) => {
  const usuario = req.user.id;

  try {
    await pool.query("DELETE FROM carrito WHERE usuario_id = $1", [usuario]);
    res.json({ message: "Carrito vaciado" });
  } catch (e) {
    res.status(500).json({ error: "Error vaciando carrito" });
  }
});

// CORS configurado explícitamente (aunque ya lo usas arriba)
app.use(cors({
  origin: "*",
  methods: "GET,POST,PUT,DELETE",
  allowedHeaders: "Content-Type, Authorization"
}));
app.use(express.json());

// Crear pedido
app.post("/pedidos", auth, async (req, res) => {
  const usuario = req.user.id;
  const { productos, total } = req.body;

  try {
    await pool.query(
      `INSERT INTO pedidos (usuario_id, productos, total) VALUES ($1, $2, $3)`,
      [usuario, productos, total]
    );

    res.json({ message: "Pedido realizado" });
  } catch (error) {
    res.status(500).json({ message: "Error creando pedido" });
  }
});

//Levanta el servidor
app.listen(8080, () =>
  console.log("Servidor corriendo en puerto 8080")
);
