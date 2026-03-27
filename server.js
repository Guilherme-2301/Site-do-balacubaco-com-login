const express = require('express');
const bodyParser = require('body-parser');
const bcrypt = require('bcryptjs');
const session = require('express-session');
const { Pool } = require('pg');

const app = express();
app.use(bodyParser.json());
app.use(express.static(__dirname));

// SESSÃO
app.use(session({
    secret: 'segredo_top',
    resave: false,
    saveUninitialized: true
}));

// BANCO DE DADOS (Atualizado para funcionar no Render e no seu PC!)
const pool = new Pool({
    connectionString: process.env.DATABASE_URL || 'postgresql://postgres:2301@localhost:5432/Sla',
    ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

// CADASTRO
app.post('/register', async (req, res) => {
    try {
        const { usuario, senha } = req.body;
        const hash = await bcrypt.hash(senha, 10);

        await pool.query(
            'INSERT INTO usuarios (usuario, senha) VALUES ($1, $2)',
            [usuario, hash]
        );

        res.send("Usuário criado 🔥");
    } catch (erro) {
        console.error("Erro no /register:", erro.message);
        res.status(500).send("Erro interno ao criar usuário ❌");
    }
});

// LOGIN
app.post('/login', async (req, res) => {
    try {
        const { usuario, senha } = req.body;

        const result = await pool.query(
            'SELECT * FROM usuarios WHERE usuario = $1',
            [usuario]
        );

        if (result.rows.length === 0) {
            return res.send("Usuário não encontrado ❌");
        }

        const user = result.rows[0];
        const valid = await bcrypt.compare(senha, user.senha);

        if (valid) {
            req.session.usuario = user.usuario; // SALVA LOGIN
            res.send("Login OK");
        } else {
            res.send("Senha errada ❌");
        }
    } catch (erro) {
        console.error("Erro no /login:", erro.message);
        res.status(500).send("Erro interno ao fazer login ❌");
    }
});

// VERIFICAR LOGIN
app.get('/me', (req, res) => {
    if (req.session.usuario) {
        res.json({ logado: true, usuario: req.session.usuario });
    } else {
        res.json({ logado: false });
    }
});

// LOGOUT
app.get('/logout', (req, res) => {
    req.session.destroy();
    res.send("Saiu");
});

// POSTS
app.post('/post', async (req, res) => {
    if (!req.session.usuario) {
        return res.status(401).send("Não autorizado");
    }

    try {
        const { conteudo } = req.body;
        const autor = req.session.usuario; 

        await pool.query(
            'INSERT INTO posts (conteudo, autor) VALUES ($1, $2)',
            [conteudo, autor]
        );

        res.send("Post salvo 🔥");
    } catch (erro) {
        console.error("Erro no /post:", erro.message);
        res.status(500).send("Erro interno ao salvar o post ❌");
    }
});

// BUSCAR POSTS
app.get('/posts', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM posts ORDER BY id DESC');
        res.json(result.rows);
    } catch (erro) {
        console.error("Erro no /posts:", erro.message);
        res.status(500).send("Erro interno ao buscar posts ❌");
    }
});

// EXCLUIR CONTA
app.delete('/usuario', async (req, res) => {
    if (!req.session.usuario) {
        return res.status(401).send("Você precisa estar logado!");
    }

    try {
        const usuarioLogado = req.session.usuario;
        
        // Deleta o usuário do banco
        await pool.query('DELETE FROM usuarios WHERE usuario = $1', [usuarioLogado]);
        
        // Destrói a sessão (faz o logout automático)
        req.session.destroy();
        
        res.send("Conta excluída com sucesso 🗑️");
    } catch (erro) {
        console.error("Erro ao excluir conta:", erro.message);
        res.status(500).send("Erro interno ao excluir conta ❌");
    }
});

// PORTA INTELIGENTE (Pega a porta do Render ou usa a 3000 no PC)
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Servidor rodando na porta ${PORT} 🚀`);
});