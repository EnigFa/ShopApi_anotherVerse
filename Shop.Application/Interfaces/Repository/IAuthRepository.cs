using Shop.Domain.Models;

namespace Shop.Application.Interfaces.Repository;

public interface IAuthRepository
{
    Task<User?> RegisterUserAsync(User user, string hash);

    Task<bool> IsExistEmailAsync(string email);

    Task<User?> GetByEmailAsync(string email);

    Task<RefreshToken> AddRefreshTokenAsync(
        RefreshToken refreshToken);

    Task<RefreshToken?> GetValidRefreshTokenAsync(
        string token);
}