using Microsoft.EntityFrameworkCore;
using Shop.Application.Interfaces.Repository;
using Shop.Domain.Models;
using Shop.Infrastructure.Data;

namespace Shop.Infrastructure.Repositories;

public class AuthRepository(ShopDbContext _context) : IAuthRepository
{
    public async Task<bool> IsExistEmailAsync(string email)
    {
        var userFromDb = await _context.Users
            .FirstOrDefaultAsync(user => user.Email == email);

        if (userFromDb == null)
        {
            return false;
        }

        return true;
    }

    public async Task<User?> RegisterUserAsync(User user, string hash)
    {
        user.PasswordHash = hash;

        await _context.Users.AddAsync(user);
        await _context.SaveChangesAsync();

        return await _context.Users
            .FirstOrDefaultAsync(userFromDb =>
                userFromDb.Email == user.Email &&
                userFromDb.PasswordHash == user.PasswordHash);
    }

    public async Task<User?> GetByEmailAsync(string email)
    {
        return await _context.Users
            .FirstOrDefaultAsync(user => user.Email == email);
    }

    public async Task<RefreshToken> AddRefreshTokenAsync(
        RefreshToken refreshToken)
    {
        await _context.RefreshTokens.AddAsync(refreshToken);
        await _context.SaveChangesAsync();

        return refreshToken;
    }

    public async Task<RefreshToken?> GetValidRefreshTokenAsync(
        string token)
    {
        return await _context.RefreshTokens
            .Include(refreshToken => refreshToken.User)
            .FirstOrDefaultAsync(refreshToken =>
                refreshToken.Token == token &&
                refreshToken.ExpiresAt > DateTime.UtcNow);
    }
}